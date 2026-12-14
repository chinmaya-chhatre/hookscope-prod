"""Exercise durable forwarding with an isolated database and an in-process destination."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import sqlite3
import time
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from hookscope.rules import ForwardRule, RetryPolicy
from hookscope.store import EventStore

SIGNING_KEY = b"local-soak-fixture"


def run(path: Path, events: int, rate: int, drain_timeout: int) -> dict:
    from hookscope.main import create_app

    rule = ForwardRule(
        "soak", "http://sink.test/events", retry=RetryPolicy(attempts=2, backoff_seconds=0.05)
    )
    definition = rule.to_dict()
    backlog = events // 4
    store = EventStore(str(path))
    expected: dict[int, int] = {}
    for number in range(1, backlog + 1):
        event_id = store.add(
            "github", {"content-type": "application/json"}, json.dumps({"number": number}),
            "valid", "", delivery_id=f"soak-{number}", select_deliveries=lambda event: [definition],
        )
        expected[event_id] = number
    if store.queue_depth() != backlog:
        raise RuntimeError("The offline backlog was not committed")

    # Open the persisted database as a new application with its normal lifespan worker.
    store = EventStore(str(path))
    received: Counter[int] = Counter()

    def sink(request: httpx.Request) -> httpx.Response:
        number = json.loads(request.content)["number"]
        received[number] += 1
        return httpx.Response(503 if number % 10 == 0 and received[number] == 1 else 204)

    latencies = []
    with httpx.Client(transport=httpx.MockTransport(sink)) as outgoing:
        app = create_app(
            store=store, secrets={"github": SIGNING_KEY.decode()}, rules=[rule], http_client=outgoing
        )
        started = time.monotonic()
        with TestClient(app) as client:
            for offset, number in enumerate(range(backlog + 1, events + 1)):
                time.sleep(max(0.0, started + offset / rate - time.monotonic()))
                body = json.dumps({"number": number}).encode()
                signature = hmac.new(SIGNING_KEY, body, hashlib.sha256).hexdigest()
                sent = time.monotonic()
                response = client.post(
                    "/hooks/github", content=body,
                    headers={
                        "Content-Type": "application/json",
                        "X-GitHub-Delivery": f"soak-{number}",
                        "X-Hub-Signature-256": f"sha256={signature}",
                    },
                )
                latencies.append((time.monotonic() - sent) * 1000)
                if response.status_code != 202 or response.json()["forwarded_to"] != ["soak"]:
                    raise RuntimeError(f"Ingress did not queue event {number} (HTTP {response.status_code})")
                expected[response.json()["id"]] = number
            deadline = time.monotonic() + drain_timeout
            while store.queue_depth() and time.monotonic() < deadline:
                time.sleep(0.05)
            queue_depth = store.queue_depth()
            if queue_depth:
                raise RuntimeError(f"Queue still has {queue_depth} outstanding jobs after {drain_timeout}s")
        elapsed = time.monotonic() - started

    with closing(sqlite3.connect(path)) as conn:
        jobs = conn.execute("SELECT event_id, state, attempt FROM deliveries ORDER BY id").fetchall()
        records = conn.execute("SELECT event_id, attempt, status_code FROM forwards ORDER BY id").fetchall()
    outcomes = defaultdict(list)
    for event_id, attempt, status in records:
        outcomes[event_id].append((attempt, status))
    expected_jobs = [
        (event_id, "completed", 2 if number % 10 == 0 else 1) for event_id, number in sorted(expected.items())
    ]
    expected_attempts = {
        event_id: [(1, 503), (2, 204)] if number % 10 == 0 else [(1, 204)]
        for event_id, number in expected.items()
    }
    expected_requests = {number: 2 if number % 10 == 0 else 1 for number in range(1, events + 1)}
    if (
        len(expected) != events or store.count() != events or jobs != expected_jobs
        or outcomes != expected_attempts or received != expected_requests
    ):
        raise RuntimeError(
            f"Delivery mismatch: expected {events} events, observed {len(jobs)} jobs, "
            f"{len(records)} forward records and {sum(received.values())} target requests"
        )
    return {
        "events": events,
        "recovered": backlog,
        "http_ingress": len(latencies),
        "requested_ingress_per_second": rate,
        "completed": len(jobs),
        "retried": events // 10,
        "attempts": len(records),
        "queue_depth": queue_depth,
        "ingress_p95_ms": round(sorted(latencies)[math.ceil(0.95 * len(latencies)) - 1], 2),
        "elapsed_seconds": round(elapsed, 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=2000)
    parser.add_argument("--rate", type=int, default=50, help="target HTTP ingress events per second")
    parser.add_argument("--drain-timeout", type=int, default=60, help="seconds to drain after ingress")
    args = parser.parse_args()
    if not 40 <= args.events <= 100_000 or not 1 <= args.rate <= 1000 or not 1 <= args.drain_timeout <= 600:
        parser.error("use 40 to 100000 events, 1 to 1000 events/s and a 1 to 600 second drain timeout")
    with TemporaryDirectory(prefix="hookscope-soak-") as directory:
        path = Path(directory)
        env = {key: value for key, value in os.environ.items() if not key.startswith("HOOKSCOPE_")}
        env.update(HOOKSCOPE_DB=str(path / "bootstrap.db"), HOOKSCOPE_LOG_LEVEL="ERROR")
        with patch.dict(os.environ, env, clear=True):
            report = run(path / "soak.db", args.events, args.rate, args.drain_timeout)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
