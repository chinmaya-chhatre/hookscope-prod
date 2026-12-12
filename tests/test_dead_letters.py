import sqlite3
from contextlib import closing

import httpx
from fastapi.testclient import TestClient

from hookscope.main import create_app
from hookscope.rules import ForwardRule, RetryPolicy, is_dead_letter
from hookscope.store import EventStore
from tests.delivery_helpers import wait_for_forwards


def _client(tmp_path, statuses: dict[str, list[int]], rules: list[ForwardRule]):
    scripts = {f"http://{host}.test/": list(steps) for host, steps in statuses.items()}

    def handler(request: httpx.Request) -> httpx.Response:
        steps = scripts[str(request.url)]
        return httpx.Response(steps.pop(0) if len(steps) > 1 else steps[0])

    store = EventStore(str(tmp_path / "test.db"))
    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    app = create_app(store=store, secrets={}, http_client=http_client, rules=rules, sleep=lambda s: None)
    return TestClient(app), store


def _fwd(status, attempt=1):
    return {"status_code": status, "attempt": attempt}


def test_is_dead_letter_rules():
    rule = ForwardRule("a", "http://a.test/", retry=RetryPolicy(attempts=3))
    assert not is_dead_letter(_fwd(200), rule)
    assert not is_dead_letter(_fwd(503, 2), rule)  # still has attempts left
    assert not is_dead_letter(_fwd(None, 1), rule)
    assert is_dead_letter(_fwd(503, 3), rule)  # exhausted
    assert is_dead_letter(_fwd(404, 1), rule)  # permanent error
    assert is_dead_letter(_fwd(503, 1), None)  # rule removed


def test_exhausted_and_permanent_failures_are_listed(tmp_path):
    rules = [
        ForwardRule("flaky", "http://flaky.test/", retry=RetryPolicy(2, backoff_seconds=0)),
        ForwardRule("gone", "http://gone.test/"),
        ForwardRule("fine", "http://fine.test/"),
    ]
    client, _ = _client(tmp_path, {"flaky": [500], "gone": [404], "fine": [200]}, rules)
    event_id = client.post("/hooks/generic", content=b"{}").json()["id"]

    dead = client.get("/api/dead-letters").json()

    assert {(d["event_id"], d["rule"], d["status_code"], d["attempt"]) for d in dead} == {
        (event_id, "flaky", 500, 2),
        (event_id, "gone", 404, 1),
    }
    assert all(d["resendable"] for d in dead)


def test_resend_success_removes_the_dead_letter(tmp_path):
    rule = ForwardRule("a", "http://a.test/")
    client, store = _client(tmp_path, {"a": [503, 200]}, [rule])
    event_id = client.post("/hooks/generic", content=b"{}").json()["id"]
    assert len(client.get("/api/dead-letters").json()) == 1

    resp = client.post(f"/api/events/{event_id}/forwards/a/resend")

    assert resp.status_code == 202
    assert resp.json() == {"delivery_id": 2, "event_id": event_id, "rule": "a", "state": "queued"}
    assert client.get("/api/dead-letters").json() == []
    with closing(sqlite3.connect(store.path)) as conn:
        assert conn.execute("SELECT state, attempt FROM deliveries ORDER BY id").fetchall() == [
            ("dead_letter", 1),
            ("completed", 2),
        ]
    stored = client.get(f"/api/events/{event_id}/forwards").json()
    attempts = [(f["attempt"], f["status_code"]) for f in stored]
    assert attempts == [(1, 503), (2, 200)]


def test_resend_failure_keeps_it_dead_and_counts_the_attempt(tmp_path):
    client, _ = _client(tmp_path, {"a": [500]}, [ForwardRule("a", "http://a.test/")])
    event_id = client.post("/hooks/generic", content=b"{}").json()["id"]

    resp = client.post(f"/api/events/{event_id}/forwards/a/resend")

    assert resp.status_code == 202
    assert resp.json()["state"] == "queued"
    dead = client.get("/api/dead-letters").json()
    assert [(d["rule"], d["attempt"]) for d in dead] == [("a", 2)]


def test_resend_unreachable_target_is_recorded_in_history(tmp_path):
    def handler(request):
        raise httpx.ConnectError("refused")

    store = EventStore(str(tmp_path / "test.db"))
    rule = ForwardRule("a", "http://a.test/")
    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = TestClient(create_app(store=store, secrets={}, http_client=http_client, rules=[rule]))
    event_id = client.post("/hooks/generic", content=b"{}").json()["id"]

    resp = client.post(f"/api/events/{event_id}/forwards/a/resend")

    assert resp.status_code == 202
    result = client.get(f"/api/events/{event_id}/forwards").json()[-1]
    assert result["attempt"] == 2
    assert result["status_code"] is None
    assert result["error"]
    assert client.get("/api/dead-letters").json()[0]["attempt"] == 2


def test_resend_errors(tmp_path):
    client, store = _client(tmp_path, {"a": [500]}, [ForwardRule("a", "http://a.test/")])
    event_id = client.post("/hooks/generic", content=b"{}").json()["id"]
    unforwarded = store.add("generic", {}, "{}", "no_secret", "")

    assert client.post("/api/events/999/forwards/a/resend").status_code == 404
    assert client.post(f"/api/events/{event_id}/forwards/nope/resend").status_code == 404
    assert client.post(f"/api/events/{unforwarded}/forwards/a/resend").status_code == 404


def test_removed_rule_is_listed_but_not_resendable(tmp_path):
    client, store = _client(tmp_path, {}, [])
    event_id = store.add("generic", {}, "{}", "no_secret", "")
    store.add_forward(event_id, "old-rule", "http://old.test/", 500, 5)

    dead = client.get("/api/dead-letters").json()

    assert [(d["rule"], d["resendable"]) for d in dead] == [("old-rule", False)]
    assert client.post(f"/api/events/{event_id}/forwards/old-rule/resend").status_code == 404


def test_dashboard_shows_dead_letters(tmp_path):
    client, _ = _client(tmp_path, {"a": [500]}, [ForwardRule("a", "http://a.test/")])
    event_id = client.post("/hooks/generic", content=b"{}").json()["id"]

    html = client.get("/").text

    assert "Dead letters (1)" in html
    assert f'data-event-id="{event_id}" data-rule="a"' in html
    assert "Re-send" in html


def test_dashboard_hides_section_without_dead_letters(tmp_path):
    client, _ = _client(tmp_path, {"a": [200]}, [ForwardRule("a", "http://a.test/")])
    client.post("/hooks/generic", content=b"{}")

    assert "Dead letters" not in client.get("/").text


def test_queue_dead_letter_survives_rule_retry_edit_and_restart(tmp_path):
    client, store = _client(tmp_path, {"a": [503]}, [ForwardRule("a", "http://a.test/")])
    event_id = client.post("/hooks/generic", content=b"{}").json()["id"]

    changed = ForwardRule("a", "http://a.test/", retry=RetryPolicy(attempts=5))
    reopened = EventStore(store.path)
    client = TestClient(create_app(store=reopened, secrets={}, rules=[changed]))

    dead = client.get("/api/dead-letters").json()
    assert [(d["event_id"], d["attempt"], d["resendable"]) for d in dead] == [(event_id, 1, True)]
    assert "Dead letters (1)" in client.get("/").text

    client = TestClient(create_app(store=reopened, secrets={}, rules=[]))
    assert client.get("/api/dead-letters").json()[0]["resendable"] is False


def test_pending_leased_and_expired_attempts_stay_out_of_dead_letters(tmp_path):
    client, store = _client(tmp_path, {}, [])
    for state in ("pending", "leased", "expired"):
        event_id = store.add("generic", {}, "{}", "no_secret", "")
        with closing(sqlite3.connect(store.path)) as conn, conn:
            conn.execute(
                "INSERT INTO deliveries (event_id, rule, state, attempt, next_attempt_at) "
                "VALUES (?, 'removed', ?, 1, 0)",
                (event_id, state),
            )
        store.add_forward(event_id, "removed", "http://a.test/", 503, 1)

    assert client.get("/api/dead-letters").json() == []
    assert "Dead letters" not in client.get("/").text


def test_historical_resends_are_reflected_after_upgrade(tmp_path):
    client, store = _client(
        tmp_path, {"a": [503], "b": [200]}, [ForwardRule("a", "http://a.test/"), ForwardRule("b", "http://b.test/")]
    )
    event_id = client.post("/hooks/generic", content=b"{}").json()["id"]
    # Older synchronous resends updated the history alone.
    store.add_forward(event_id, "a", "http://a.test/", 200, 1, attempt=2)
    store.add_forward(event_id, "b", "http://b.test/", 503, 1, attempt=2)

    dead = client.get("/api/dead-letters").json()
    assert [(d["rule"], d["attempt"]) for d in dead] == [("b", 2)]


def test_queued_resend_survives_restart_and_uses_rule_snapshot(tmp_path):
    old = ForwardRule("a", "http://old.test/")
    client, store = _client(tmp_path, {"old": [500]}, [old])
    event_id = client.post("/hooks/generic", content=b'{"captured":true}').json()["id"]
    current = ForwardRule("a", "http://current.test/", retry=RetryPolicy(attempts=4))
    requests = []

    def handler(request):
        requests.append(request)
        # A manual re-send schedules exactly one additional attempt, even for retryable errors.
        return httpx.Response(503)

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        app = create_app(store=store, secrets={}, http_client=http, rules=[current])
        # Leave consumption paused so the request can be checked independently of delivery.
        app.state.delivery_worker_running = True
        path = f"/api/events/{event_id}/forwards/a/resend"
        client = TestClient(app)
        receipt = client.post(path)
        assert receipt.status_code == 202
        duplicate = client.post(path)
        assert duplicate.status_code == 409
        assert duplicate.json()["error"]["code"] == "delivery_in_progress"
        assert requests == []
        assert len(store.list_forwards(event_id)) == 1
        assert store.queue_depth() == 1

        reopened = EventStore(store.path)
        app = create_app(store=reopened, secrets={}, http_client=http, rules=[])
        with TestClient(app) as restarted:
            wait_for_forwards(reopened, event_id, count=2)
            latest = restarted.get("/api/dead-letters").json()[0]
            assert (latest["attempt"], latest["status_code"], latest["resendable"]) == (2, 503, False)
        assert len(requests) == 1
        assert str(requests[0].url) == "http://current.test/"
        assert requests[0].content == b'{"captured":true}'
        assert requests[0].headers["X-HookScope-Event-Id"] == str(event_id)
        assert reopened.queue_depth() == 0


def test_legacy_forward_can_be_queued_for_resend(tmp_path):
    client, store = _client(tmp_path, {"a": [200]}, [ForwardRule("a", "http://a.test/")])
    event_id = store.add("generic", {}, "{}", "no_secret", "")
    store.add_forward(event_id, "a", "http://a.test/", 404, 1, attempt=7)

    assert client.post(f"/api/events/{event_id}/forwards/a/resend").status_code == 202
    assert [(f["attempt"], f["status_code"]) for f in store.list_forwards(event_id)] == [
        (7, 404),
        (8, 200),
    ]
