import sqlite3
from contextlib import closing

import pytest

from hookscope.store import EventStore


def test_existing_store_creates_delivery_table_without_backfilling(tmp_path):
    path = str(tmp_path / "events.db")
    store = EventStore(path)
    event = store.add("github", {}, "{}", "valid", "")
    # Remove just the new table to represent the database layout before the upgrade.
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE deliveries")
        conn.execute(
            "INSERT INTO forwards (event_id, rule, target_url, forwarded_at, elapsed_ms)"
            " VALUES (?, 'support', 'https://example.test', '2026-01-01', 42)",
            (event,),
        )

    for _ in range(2):
        store = EventStore(path)
        assert store.get(event)["source"] == "github"
        assert store.list_forwards(event)[0]["elapsed_ms"] == 42
        with closing(sqlite3.connect(path)) as conn:
            assert conn.execute("SELECT COUNT(*) FROM deliveries").fetchone() == (0,)


def test_delivery_defaults_and_constraints(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    event = store.add("github", {}, "{}", "valid", "")
    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.execute(
            "INSERT INTO deliveries (event_id, rule, next_attempt_at) VALUES (?, ?, ?)",
            (event, "support", 123),
        )
        assert conn.execute(
            "SELECT event_id, rule, attempt, state, next_attempt_at FROM deliveries"
        ).fetchone() == (event, "support", 0, "pending", 123)
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE deliveries SET attempt = -1")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE deliveries SET state = 'typo'")


def test_purge_removes_only_delivery_rows_for_deleted_events(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    old = store.add("github", {}, "{}", "valid", "")
    kept = store.add("stripe", {}, "{}", "valid", "")
    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.executemany(
            "INSERT INTO deliveries (event_id, rule, next_attempt_at) VALUES (?, 'support', 123)",
            [(old,), (kept,)],
        )

    assert store.purge(keep_last=1) == 1
    assert store.get(old) is None
    assert store.get(kept)["source"] == "stripe"
    with closing(sqlite3.connect(store.path)) as conn:
        assert conn.execute("SELECT event_id FROM deliveries").fetchall() == [(kept,)]
