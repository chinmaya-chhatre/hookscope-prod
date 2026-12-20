"""Exercise event and delivery transactions against a real PostgreSQL server."""

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from hookscope.postgres import PostgresStore, postgres_pool
from hookscope.store import body_bytes

TARGET = "https://example.test/tickets"
RULE = {"name": "support", "retry": {"attempts": 1}}


@pytest.fixture
def storage():
    with postgres_pool(os.environ["HOOKSCOPE_TEST_POSTGRES_URL"]) as pool:
        with pool.connection() as conn:
            conn.execute("TRUNCATE hookscope.events CASCADE")
        yield PostgresStore(pool)


def test_concurrent_captures_enqueue_only_the_original(storage):
    raw = b"\xff\x00"
    selected = []

    def select(event):
        selected.append(event)
        return [RULE]

    def capture(_):
        return storage.add(
            "github",
            {"Authorization": "fixture-secret"},
            raw.decode(errors="replace"),
            "valid",
            "",
            raw_body=raw,
            delivery_id="message-1",
            select_deliveries=select,
        )

    with ThreadPoolExecutor(max_workers=4) as workers:
        ids = list(workers.map(capture, range(4)))

    original = storage.get(min(ids))
    assert original == selected[0]
    assert len(selected) == 1
    assert original["headers"] == {"Authorization": "[redacted]"}
    assert body_bytes(original) == raw
    assert original["body"] == raw.decode(errors="replace")
    assert original["duplicate_of"] is None
    assert all(storage.get(event_id)["duplicate_of"] == original["id"] for event_id in ids
               if event_id != original["id"])
    assert storage.queue_depth() == 1
    assert storage.delivery_counts() == [("github", "valid", 4)]


def test_capture_rolls_back_if_job_insert_fails(storage):
    from psycopg.errors import NotNullViolation

    with pytest.raises(NotNullViolation):
        storage.add(
            "github", {}, "body", "valid", "", select_deliveries=lambda _: [RULE, {"name": None}]
        )
    assert storage.count() == 0
    assert storage.queue_depth() == 0


def test_claims_retry_history_and_resend_are_consistent(storage):
    event_id = storage.add("github", {}, "body", "valid", "", select_deliveries=lambda _: [RULE])
    now = time.time()
    tokens = ("worker-a", "worker-b")

    with ThreadPoolExecutor(max_workers=2) as workers:
        claims = list(workers.map(lambda token: storage.claim_deliveries(token, now, 60), tokens))

    assert sorted(map(len, claims)) == [0, 1]
    winner = 0 if claims[0] else 1
    token = tokens[winner]
    (job,) = claims[winner]
    assert json.loads(job["rule_definition"]) == RULE
    stale = (job["id"], tokens[1 - winner])
    assert storage.add_forward(
        event_id, "support", TARGET, 200, 1, delivery_claim=stale, delivery_state="completed"
    ) is None
    assert storage.list_forwards(event_id) == []

    retry_at = now + 30
    first = storage.add_forward(
        event_id, "support", TARGET, 503, 1,
        delivery_claim=(job["id"], token), delivery_state="pending",
        delivery_next_attempt_at=retry_at,
    )
    assert storage.claim_deliveries("retry", retry_at - 1, 60) == []
    (retry,) = storage.claim_deliveries("retry", retry_at, 60)
    assert retry["attempt"] == 1
    failed = storage.add_forward(
        event_id, "support", TARGET, None, 1, attempt=2,
        delivery_claim=(retry["id"], "retry"), delivery_state="dead_letter",
    )
    (dead_letter,) = storage.dead_letter_candidates()
    assert (dead_letter["id"], dead_letter["delivery_attempt"]) == (failed, 2)

    resent = storage.enqueue_resend(event_id, RULE, now)
    assert isinstance(resent, int)
    assert storage.enqueue_resend(event_id, RULE, now) == "delivery_in_progress"
    (job,) = storage.claim_deliveries("resend", time.time(), 60)
    completed = storage.add_forward(
        event_id, "support", TARGET, 204, 1, attempt=3,
        delivery_claim=(job["id"], "resend"), delivery_state="completed",
    )
    attempts = storage.forwards_by_event([event_id, -1])
    assert [row["id"] for row in attempts[event_id]] == [first, failed, completed]
    assert attempts[-1] == []
    assert storage.latest_forwards() == [attempts[event_id][-1]]
    assert set(storage.forward_counts()) == {("support", "failure", 2), ("support", "success", 1)}
    assert storage.dead_letter_candidates() == []
    assert storage.queue_depth() == 0


def test_lease_expiry_and_release(storage):
    event_id = storage.add("github", {}, "body", "valid", "", select_deliveries=lambda _: [RULE])
    now = time.time()
    (initial,) = storage.claim_deliveries("initial", now, 60, event_id)
    assert storage.renew_deliveries("initial", 60)
    storage.release_deliveries("initial")
    (reclaimed,) = storage.claim_deliveries("next", time.time(), 60, event_id)
    assert initial["id"] == reclaimed["id"]
    storage.expire_delivery(reclaimed["id"], "initial", "invalid_rule_snapshot")
    assert storage.queue_depth() == 1
    storage.expire_delivery(reclaimed["id"], "next", "invalid_rule_snapshot")
    assert storage.queue_depth() == 0

    storage.add("github", {}, "old job", "valid", "", select_deliveries=lambda _: [RULE])
    assert storage.claim_deliveries("worker", time.time() + 120, 60, max_age_seconds=60) == []
    assert storage.queue_depth() == 0
