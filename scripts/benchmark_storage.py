"""Compare the HookScope storage backends with a deterministic synthetic workload."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from hookscope.postgres import PostgresStore, postgres_pool
from hookscope.store import EventStore


def latency(operation: Callable[[], object], repeats: int) -> dict[str, float]:
    operation()  # Warm each query independently.
    samples = []
    for _ in range(repeats):
        start = perf_counter_ns()
        operation()
        samples.append((perf_counter_ns() - start) / 1_000_000)
    samples.sort()
    return {
        f"p{percentile}": round(samples[math.ceil(repeats * percentile / 100) - 1], 3)
        for percentile in (50, 95)
    }


def fixture_rows(events: int) -> Iterator[tuple[str, str, str, str, str]]:
    for index in range(events):
        source = ("stripe", "github", "slack", "generic")[index % 4]
        body = json.dumps(
            {"sequence": index, "data": "x" * 512, "label": "first-capture-only" if index == 0 else "sample"}
        )
        yield source, "2026-01-01T00:00:00+00:00", '{"content-type":"application/json"}', body, "valid"


def seed(storage: EventStore | PostgresStore, events: int) -> None:
    columns = "(source, received_at, headers, body, verification)"
    if isinstance(storage, EventStore):
        with closing(sqlite3.connect(storage.path)) as conn, conn:
            conn.executemany(f"INSERT INTO events {columns} VALUES (?, ?, ?, ?, ?)", fixture_rows(events))
        return
    with storage.pool.connection() as conn:
        with conn.cursor().copy(f"COPY hookscope.events {columns} FROM STDIN") as copy:
            for source, received_at, headers, body, verification in fixture_rows(events):
                copy.write_row((source, received_at, headers, body.encode(), verification))


def measure(
    storage: EventStore | PostgresStore, events: int, repeats: int, writes: int = 200
) -> dict[str, object]:
    if events < 4 or repeats < 1 or writes < 1:
        raise ValueError("Use at least four events, one timed read and one timed write")
    if storage.count():
        raise ValueError("Use a dedicated empty benchmark database")

    seed(storage, events)
    latest = storage.list()
    first = storage.list(q="first-capture-only")
    cursor = latest[-1]["id"]
    if storage.count() != events or len(latest) != min(50, events) or len(first) != 1:
        raise RuntimeError("Benchmark fixture or query results are incomplete")
    source_page = storage.list(source="stripe")
    next_page = storage.list(before_id=cursor)
    if len(source_page) != min(50, (events + 3) // 4) or len(next_page) != min(50, max(0, events - 50)):
        raise RuntimeError("Benchmark filter or cursor returned unexpected results")

    read_latency = {
        "latest_page": latency(lambda: storage.list(), repeats),
        "source_page": latency(lambda: storage.list(source="stripe"), repeats),
        "next_page": latency(lambda: storage.list(before_id=cursor), repeats),
        "rare_substring": latency(lambda: storage.list(q="first-capture-only"), repeats),
    }
    payload = json.dumps({"sequence": events, "data": "x" * 512, "label": "sample"})
    started = perf_counter_ns()
    for _ in range(writes):
        storage.add("generic", {"Content-Type": "application/json"}, payload, "valid", "")
    seconds = (perf_counter_ns() - started) / 1_000_000_000
    if storage.count() != events + writes:
        raise RuntimeError("Benchmark writes did not persist")

    return {
        "events": events,
        "read_repeats": repeats,
        "write_samples": writes,
        "write_events_per_second": round(writes / seconds, 1),
        "read_latency_ms": read_latency,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=200_000)
    parser.add_argument("--read-repeats", type=int, default=30)
    parser.add_argument(
        "--sqlite-directory", type=Path, help="parent directory for the temporary SQLite file"
    )
    args = parser.parse_args()
    if args.events < 4 or args.read_repeats < 1:
        parser.error("use at least four events and one timed read")
    dsn = os.environ.get("HOOKSCOPE_BENCHMARK_POSTGRES_URL")
    if not dsn:
        parser.error("set HOOKSCOPE_BENCHMARK_POSTGRES_URL to a dedicated empty PostgreSQL database")

    with (
        postgres_pool(dsn, min_size=1, max_size=1) as pool,
        TemporaryDirectory(prefix="hookscope-benchmark-", dir=args.sqlite_directory) as directory,
    ):
        postgres = PostgresStore(pool)
        if postgres.count():
            parser.error("PostgreSQL benchmark database already contains events")
        with pool.connection() as conn:
            server_version = conn.info.server_version
        sqlite = EventStore(str(Path(directory) / "benchmark.db"))
        if sqlite.journal_mode != "wal":
            parser.error("the SQLite benchmark requires a filesystem that supports WAL")
        result = {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "sqlite_version": sqlite3.sqlite_version,
            "postgres_server_version_num": server_version,
            "sqlite_wal": measure(sqlite, args.events, args.read_repeats),
            "postgres": measure(postgres, args.events, args.read_repeats),
        }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
