import json
import sqlite3
from contextlib import closing

import httpx
import pytest
from fastapi.testclient import TestClient

from hookscope.main import create_app
from hookscope.rules import ForwardRule, RetryPolicy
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


def test_failed_enqueue_rolls_back_event_and_every_job(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.execute(
            "CREATE TRIGGER fail_enqueue BEFORE INSERT ON deliveries WHEN NEW.rule = 'second' "
            "BEGIN SELECT RAISE(ABORT, 'queue write failed'); END"
        )

    with pytest.raises(sqlite3.IntegrityError, match="queue write failed"):
        store.add(
            "github", {}, "{}", "valid", "",
            select_deliveries=lambda event: [{"name": "first"}, {"name": "second"}],
        )

    assert store.count() == 0
    with closing(sqlite3.connect(store.path)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM deliveries").fetchone() == (0,)


def test_ingress_commits_jobs_before_forwarding_and_records_outcomes(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    rules = [
        ForwardRule("first", "http://sink.test/first", retry=RetryPolicy(attempts=2)),
        ForwardRule("second", "http://sink.test/second"),
        ForwardRule("different-source", "http://sink.test/other", source="stripe"),
    ]

    def target(request):
        with closing(sqlite3.connect(store.path)) as conn:
            rows = conn.execute(
                "SELECT rule, state, rule_definition FROM deliveries ORDER BY id"
            ).fetchall()
        assert len(rows) == 2
        assert [row[0] for row in rows] == ["first", "second"]
        if request.url.path == "/first":
            assert rows[0][1] == "pending"
            assert json.loads(rows[0][2]) == rules[0].to_dict()
            assert store.count() == 1
            return httpx.Response(204)
        assert request.url.path == "/second"
        return httpx.Response(400)

    with httpx.Client(transport=httpx.MockTransport(target)) as outgoing:
        app = create_app(
            store=store, secrets={}, rules=rules, http_client=outgoing, admin_password=None
        )
        with TestClient(app) as client:
            headers = {"X-GitHub-Delivery": "same-id"}
            original = client.post("/hooks/github", json={}, headers=headers)
            repeated = client.post("/hooks/github", json={}, headers=headers)

    assert original.status_code == repeated.status_code == 202
    assert original.json()["forwarded_to"] == ["first", "second"]
    assert repeated.json()["forwarded_to"] == []
    with closing(sqlite3.connect(store.path)) as conn:
        assert conn.execute(
            "SELECT event_id, rule, attempt, state FROM deliveries ORDER BY id"
        ).fetchall() == [
            (original.json()["id"], "first", 1, "completed"),
            (original.json()["id"], "second", 1, "dead_letter"),
        ]


def test_retention_preserves_pending_jobs_until_they_finish(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    original = store.add(
        "github", {}, "{}", "valid", "",
        select_deliveries=lambda event: [{"name": "support"}],
    )
    newest = store.add("github", {}, "{}", "valid", "")

    assert store.purge(keep_last=1, protect_active_deliveries=True) == 0
    store.add_forward(original, "support", "https://example.test", 200, 1, delivery_state="completed")
    assert store.purge(keep_last=1, protect_active_deliveries=True) == 1
    assert store.get(original) is None
    assert store.get(newest) is not None
