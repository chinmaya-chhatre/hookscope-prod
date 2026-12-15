import json
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from textwrap import dedent
from threading import Barrier, Event
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from hookscope import main as hookscope_main
from hookscope.main import create_app
from hookscope.rules import ForwardRule, RetryPolicy
from hookscope.store import EventStore
from tests.delivery_helpers import wait_for_forwards


def test_existing_store_creates_delivery_table_without_backfilling(tmp_path):
    path = str(tmp_path / "events.db")
    store = EventStore(path)
    event = store.add("github", {}, "{}", "valid", "")
    # Remove just the new table to represent the database layout before the upgrade.
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE schema_version")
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
            assert rows[0][1] == "leased"
            assert json.loads(rows[0][2]) == rules[0].to_dict()
            assert store.get(int(request.headers["X-HookScope-Event-Id"]))["source"] == "github"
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
            wait_for_forwards(store, original.json()["id"], 2)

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


def test_workers_claim_due_jobs_once_and_only_current_lease_can_record(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    event_id = store.add(
        "github", {}, "{}", "valid", "",
        select_deliveries=lambda event: [ForwardRule("support", "http://sink.test").to_dict()],
    )
    now = int(time.time())
    with closing(sqlite3.connect(store.path)) as conn:
        due = conn.execute("SELECT next_attempt_at FROM deliveries").fetchone()[0]
    assert store.claim_deliveries("too-early", due - 1, 30) == []
    gate = Barrier(2)

    def claim(token):
        gate.wait(timeout=5)
        return store.claim_deliveries(token, now, 30)

    with ThreadPoolExecutor(max_workers=2) as workers:
        batches = list(workers.map(claim, ["worker-a", "worker-b"]))
    assert sorted(map(len, batches)) == [0, 1]
    original_token = "worker-a" if batches[0] else "worker-b"
    delivery_id = (batches[0] or batches[1])[0]["id"]
    assert store.claim_deliveries("another", now, 30) == []
    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.execute("UPDATE deliveries SET lease_expires_at = ? WHERE id = ?", (now, delivery_id))

    assert not store.renew_deliveries(original_token, 30)
    assert store.claim_deliveries("recovered", now, 30)[0]["id"] == delivery_id
    assert store.add_forward(
        event_id, "support", "http://sink.test", 400, 1,
        delivery_state="dead_letter", delivery_claim=(delivery_id, original_token),
    ) is None
    assert store.add_forward(
        event_id, "support", "http://sink.test", 204, 1,
        delivery_state="completed", delivery_claim=(delivery_id, "recovered"),
    ) is not None
    assert [row["status_code"] for row in store.list_forwards(event_id)] == [204]
    assert store.claim_deliveries("finished", now + 60, 30) == []


def test_lifespan_worker_resumes_stored_snapshot_and_attempt_number(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    rule = ForwardRule("support", "http://sink.test/original", retry=RetryPolicy(2))
    event_id = store.add(
        "github", {}, "{}", "valid", "", select_deliveries=lambda event: [rule.to_dict()],
    )
    now = int(time.time())
    job = store.claim_deliveries("first-worker", now, 30)[0]
    store.add_forward(
        event_id, rule.name, rule.target_url, 503, 1,
        delivery_state="leased", delivery_claim=(job["id"], "first-worker"),
    )
    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.execute("UPDATE deliveries SET lease_expires_at = ? WHERE id = ?", (now, job["id"]))

    sending = Event()
    unblock = Event()
    requests = []

    def target(request):
        requests.append((request.url.path, request.headers["X-HookScope-Event-Id"]))
        sending.set()
        if not unblock.wait(5):
            raise RuntimeError("test did not release the destination")
        return httpx.Response(503)

    with httpx.Client(transport=httpx.MockTransport(target)) as outgoing:
        app = create_app(
            store=store, secrets={}, rules=[], http_client=outgoing, admin_password="",
        )
        with TestClient(app) as client:
            try:
                assert sending.wait(5)
                assert client.get("/healthz").status_code == 200
                assert client.post("/hooks/github", json={}).status_code == 202
            finally:
                unblock.set()

    assert requests == [("/original", str(event_id))]
    assert [row["attempt"] for row in store.list_forwards(event_id)] == [1, 2]
    with closing(sqlite3.connect(store.path)) as conn:
        assert conn.execute(
            "SELECT state, lease_token, lease_expires_at FROM deliveries WHERE id = ?", (job["id"],)
        ).fetchone() == ("dead_letter", None, None)


def test_startup_recovers_pending_jobs_and_expired_claim_after_process_exit(tmp_path):
    path = tmp_path / "events.db"
    witness = tmp_path / "sent.json"
    store = EventStore(str(path))
    rule = ForwardRule("support", "http://sink.test/support")

    def enqueue():
        return store.add(
            "github", {}, "{}", "valid", "",
            select_deliveries=lambda event: [rule.to_dict()],
        )

    interrupted = enqueue()
    # Exit inside the real worker's outbound request, before it can commit the result
    # or run lifespan cleanup. The mock records what the receiver saw.
    child = subprocess.run(
        [
            sys.executable, "-c",
            dedent(
                """
                import json
                import os
                import sys
                from pathlib import Path
                from threading import Event

                import httpx
                from fastapi.testclient import TestClient

                from hookscope.main import create_app
                from hookscope.store import EventStore

                def target(request):
                    Path(sys.argv[2]).write_text(json.dumps([
                        request.url.path, request.headers["X-HookScope-Event-Id"],
                    ]))
                    os._exit(23)

                store = EventStore(sys.argv[1])
                with httpx.Client(transport=httpx.MockTransport(target)) as outgoing:
                    app = create_app(store=store, secrets={}, rules=[], http_client=outgoing)
                    with TestClient(app):
                        Event().wait(5)
                """
            ),
            str(path), str(witness),
        ],
        capture_output=True, text=True, timeout=15,
    )
    assert child.returncode == 23, child.stderr
    assert json.loads(witness.read_text()) == ["/support", str(interrupted)]
    assert store.list_forwards(interrupted) == []
    pending = enqueue()
    future = enqueue()
    with closing(sqlite3.connect(path)) as conn, conn:
        claim = conn.execute(
            "SELECT id, state, attempt, lease_token, lease_expires_at FROM deliveries WHERE event_id = ?",
            (interrupted,),
        ).fetchone()
        assert claim[1:3] == ("leased", 0)
        assert claim[3] and claim[4] > time.time()
        conn.execute(
            "UPDATE deliveries SET next_attempt_at = ? WHERE event_id = ?", (time.time() + 3600, future)
        )

    reopened = EventStore(str(path))
    requests = []

    def target(request):
        requests.append((request.url.path, request.headers["X-HookScope-Event-Id"]))
        return httpx.Response(204)

    with httpx.Client(transport=httpx.MockTransport(target)) as outgoing:
        app = create_app(store=reopened, secrets={}, rules=[], http_client=outgoing)
        with TestClient(app):
            wait_for_forwards(reopened, pending)
            assert requests == [("/support", str(pending))]
            assert reopened.list_forwards(interrupted) == []
            # Advance the persisted expiry boundary without waiting out a five-minute lease.
            with closing(sqlite3.connect(path)) as conn, conn:
                conn.execute("UPDATE deliveries SET lease_expires_at = 0 WHERE id = ?", (claim[0],))
            wait_for_forwards(reopened, interrupted)

    assert requests == [("/support", str(pending)), ("/support", str(interrupted))]
    assert [(row["attempt"], row["status_code"]) for row in reopened.list_forwards(interrupted)] == [(1, 204)]
    assert reopened.list_forwards(future) == []
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute(
            "SELECT id, state, attempt, lease_token, lease_expires_at FROM deliveries WHERE event_id = ?",
            (interrupted,),
        ).fetchone() == (claim[0], "completed", 1, None, None)


def test_worker_persists_retry_and_processes_other_jobs_before_it_is_due(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    retry_rule = ForwardRule(
        "retry",
        "http://sink.test/retry",
        retry=RetryPolicy(attempts=2, backoff_seconds=30, max_backoff_seconds=60),
    )
    other_rule = ForwardRule("other", "http://sink.test/other")
    first = store.add("github", {}, "{}", "valid", "", select_deliveries=lambda event: [retry_rule.to_dict()])
    second = store.add(
        "github", {}, "{}", "valid", "", select_deliveries=lambda event: [other_rule.to_dict()]
    )
    requests = []

    def target(request):
        requests.append((request.url.path, request.headers["X-HookScope-Event-Id"]))
        if len(requests) == 1:
            return httpx.Response(429, headers={"Retry-After": "45"})
        return httpx.Response(204)

    def no_sleep(delay):
        pytest.fail(f"delivery worker slept for {delay}s")

    started = time.time()
    with httpx.Client(transport=httpx.MockTransport(target)) as outgoing:
        app = create_app(store=store, secrets={}, rules=[], http_client=outgoing, sleep=no_sleep)
        with TestClient(app):
            wait_for_forwards(store, second, 1)
            with closing(sqlite3.connect(store.path)) as conn, conn:
                state, attempt, due, token, expiry = conn.execute(
                    "SELECT state, attempt, next_attempt_at, lease_token, lease_expires_at "
                    "FROM deliveries WHERE event_id = ?",
                    (first,),
                ).fetchone()
                assert (state, attempt, token, expiry) == ("pending", 1, None, None)
                assert due >= started + 45
                assert store.claim_deliveries("too-early", due - 0.001, 30, first) == []
                conn.execute("UPDATE deliveries SET next_attempt_at = ? WHERE event_id = ?", (0, first))
            wait_for_forwards(store, first, 2)

    assert requests == [("/retry", str(first)), ("/other", str(second)), ("/retry", str(first))]
    assert [(row["attempt"], row["status_code"]) for row in store.list_forwards(first)] == [
        (1, 429),
        (2, 204),
    ]


@pytest.mark.parametrize("status", [204, 503])
def test_shutdown_finishes_current_attempt_and_releases_unsent_claims(tmp_path, monkeypatch, status):
    store = EventStore(str(tmp_path / "events.db"))
    first = ForwardRule("first", "http://sink.test/first", retry=RetryPolicy(2, 30, 60))
    second = ForwardRule("second", "http://sink.test/second")
    event = store.add(
        "github", {}, "{}", "valid", "",
        select_deliveries=lambda event: [first.to_dict(), second.to_dict()],
    )
    other = store.add(
        "github", {}, "{}", "valid", "", select_deliveries=lambda event: [second.to_dict()],
    )
    assert store.claim_deliveries("other-worker", time.time(), 300, other)
    sending = Event()
    shutdown_started = Event()
    requests = []

    def target(request):
        requests.append(request.url.path)
        if request.url.path == "/first":
            sending.set()
            assert shutdown_started.wait(5)
            return httpx.Response(status)
        return httpx.Response(204)

    join_worker = hookscope_main.run_in_threadpool

    async def observe_shutdown(join):
        shutdown_started.set()
        await join_worker(join)

    monkeypatch.setattr(hookscope_main, "run_in_threadpool", observe_shutdown)
    with httpx.Client(transport=httpx.MockTransport(target)) as outgoing:
        app = create_app(store=store, secrets={}, rules=[], http_client=outgoing)
        with TestClient(app):
            assert sending.wait(5)

        assert requests == ["/first"]
        assert [(row["attempt"], row["status_code"]) for row in store.list_forwards(event)] == [(1, status)]
        with closing(sqlite3.connect(store.path)) as conn:
            jobs = conn.execute(
                "SELECT state, attempt, lease_token, lease_expires_at, next_attempt_at "
                "FROM deliveries ORDER BY id"
            ).fetchall()
        assert jobs[0][:4] == ("completed" if status == 204 else "pending", 1, None, None)
        if status == 503:
            assert jobs[0][4] > time.time()
        assert jobs[1][:4] == ("pending", 0, None, None)
        assert jobs[2][:3] == ("leased", 0, "other-worker")

        reopened = EventStore(store.path)
        restarted = create_app(store=reopened, secrets={}, rules=[], http_client=outgoing)
        with TestClient(restarted):
            wait_for_forwards(reopened, event, 2)
        assert requests == ["/first", "/second"]
        assert reopened.list_forwards(other) == []


@pytest.mark.parametrize("use_lifespan", [True, False])
def test_large_event_drains_in_bounded_delivery_batches(tmp_path, use_lifespan):
    store = EventStore(str(tmp_path / "events.db"))
    rules = [ForwardRule(f"sink-{i}", f"http://sink.test/{i}") for i in range(19)]
    observed = []

    def target(request):
        with closing(sqlite3.connect(store.path)) as conn:
            leased = conn.execute("SELECT COUNT(*) FROM deliveries WHERE state = 'leased'").fetchone()[0]
        observed.append((request.url.path, leased))
        return httpx.Response(204)

    with httpx.Client(transport=httpx.MockTransport(target)) as outgoing:
        app = create_app(store=store, secrets={}, rules=rules, http_client=outgoing, admin_password=None)
        client = TestClient(app)
        with client if use_lifespan else nullcontext(client):
            response = client.post("/hooks/github", json={})
            assert response.status_code == 202
            event_id = response.json()["id"]
            wait_for_forwards(store, event_id, len(rules))

    assert observed == list(zip([f"/{i}" for i in range(19)], [*range(16, 0, -1), 3, 2, 1], strict=True))
    assert store.queue_depth() == 0


def test_maximum_job_age_preserves_attempt_history_and_protects_active_lease(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    rule = ForwardRule("support", "http://sink.test", retry=RetryPolicy(attempts=3))
    old = store.add(
        "github", {}, "{}", "valid", "", select_deliveries=lambda event: [rule.to_dict()]
    )
    leased = store.add(
        "github", {}, "{}", "valid", "", select_deliveries=lambda event: [rule.to_dict()]
    )
    now = time.time()
    retry = store.claim_deliveries("first", now, 30, old)[0]
    active = store.claim_deliveries("other", now, 30, leased)[0]
    store.add_forward(
        old, "support", rule.target_url, 503, 1, delivery_state="pending",
        delivery_claim=(retry["id"], "first"), delivery_next_attempt_at=now + 3600,
    )
    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.execute("UPDATE deliveries SET enqueued_at = ?", (now - 60,))
    fresh = store.add(
        "github", {}, "{}", "valid", "", select_deliveries=lambda event: [rule.to_dict()]
    )

    assert store.claim_deliveries("worker", time.time(), 30, max_age_seconds=60)[0]["event_id"] == fresh
    assert [row["status_code"] for row in store.list_forwards(old)] == [503]
    with closing(sqlite3.connect(store.path)) as conn, conn:
        assert conn.execute(
            "SELECT state, expiry_reason, attempt, lease_token FROM deliveries ORDER BY id"
        ).fetchall() == [
            ("expired", "max_age_exceeded", 1, None),
            ("leased", None, 0, "other"),
            ("leased", None, 0, "worker"),
        ]
        conn.execute("UPDATE deliveries SET lease_expires_at = ? WHERE id = ?", (now, active["id"]))
    assert store.claim_deliveries("recovery", time.time(), 30, max_age_seconds=60) == []
    with closing(sqlite3.connect(store.path)) as conn:
        assert conn.execute(
            "SELECT state, expiry_reason, lease_token, lease_expires_at FROM deliveries WHERE id = ?",
            (active["id"],),
        ).fetchone() == ("expired", "max_age_exceeded", None, None)


def test_legacy_pending_job_keeps_its_retry_schedule_on_migration(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    event = store.add("github", {}, "{}", "valid", "")
    retry_at = time.time() + 3600
    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.execute("DROP TABLE schema_version")
        conn.execute("DROP INDEX deliveries_active_age")
        conn.execute("ALTER TABLE deliveries DROP COLUMN enqueued_at")
        conn.execute("ALTER TABLE deliveries DROP COLUMN expiry_reason")
        conn.execute(
            "INSERT INTO deliveries (event_id, rule, attempt, next_attempt_at) VALUES (?, ?, ?, ?)",
            (event, "support", 1, retry_at),
        )
    started = time.time()
    migrated_at = None
    for _ in range(2):
        EventStore(store.path)
        with closing(sqlite3.connect(store.path)) as conn:
            state, attempt, due, enqueued_at, reason = conn.execute(
                "SELECT state, attempt, next_attempt_at, enqueued_at, expiry_reason FROM deliveries"
            ).fetchone()
        assert (state, attempt, due, reason) == ("pending", 1, retry_at, None)
        assert started <= enqueued_at <= time.time()
        if migrated_at is None:
            migrated_at = enqueued_at
        else:
            assert enqueued_at == migrated_at


def test_inline_retry_expires_without_an_extra_http_request(tmp_path, monkeypatch):
    monkeypatch.setenv("HOOKSCOPE_DELIVERY_MAX_AGE_SECONDS", "1")
    store = EventStore(str(tmp_path / "events.db"))
    rule = ForwardRule(
        "support", "http://sink.test", retry=RetryPolicy(attempts=2, backoff_seconds=2)
    )
    elapsed = 0.0
    requests = []

    def target(request):
        requests.append(request.url)
        return httpx.Response(503)

    def sleep(delay):
        nonlocal elapsed
        elapsed += delay

    real_time = time.time
    monkeypatch.setattr(
        hookscope_main, "time", SimpleNamespace(time=lambda: real_time() + elapsed, monotonic=time.monotonic)
    )
    with httpx.Client(transport=httpx.MockTransport(target)) as outgoing:
        app = create_app(
            store=store, secrets={}, rules=[rule], http_client=outgoing,
            sleep=sleep, clock=lambda: elapsed,
        )
        response = TestClient(app).post("/hooks/github", json={"action": "opened"})
    assert response.status_code == 202
    assert len(requests) == 1
    with closing(sqlite3.connect(store.path)) as conn:
        assert conn.execute("SELECT state, expiry_reason, attempt FROM deliveries").fetchone() == (
            "expired", "max_age_exceeded", 1,
        )
