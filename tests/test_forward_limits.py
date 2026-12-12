from concurrent.futures import ThreadPoolExecutor
from threading import Event

import httpx
import pytest
from fastapi.testclient import TestClient

from hookscope.limits import CONCURRENCY_LIMIT_ERROR, RATE_LIMIT_ERROR, ForwardLimits
from hookscope.main import create_app
from hookscope.rules import ForwardRule, InvalidRuleError, RetryPolicy, parse_rules
from hookscope.store import EventStore
from tests.delivery_helpers import wait_for_forwards

TARGET = "https://receiver.test/hooks"


@pytest.mark.parametrize(
    "fields",
    [
        {"rate_per_second": True},
        {"rate_per_second": 0},
        {"rate_per_second": float("nan")},
        {"rate_per_second": float("inf")},
        {"burst": 2},
        {"rate_per_second": 1, "burst": 2.5},
        {"max_concurrency": False},
        {"max_concurrency": 0},
    ],
)
def test_invalid_limit_definitions_are_rejected(fields):
    with pytest.raises(InvalidRuleError):
        parse_rules([{"name": "ops", "target_url": TARGET, **fields}])


def test_concurrency_rejection_preserves_tokens_and_errors_release_slots():
    limits = ForwardLimits(lambda: 0)
    entered, release = Event(), Event()

    def hold_slot():
        with limits.admit("ops", 1, 2, 1) as rejection:
            assert rejection is None
            entered.set()
            assert release.wait(timeout=5)
            raise RuntimeError("transport failed")

    with ThreadPoolExecutor(max_workers=1) as workers:
        job = workers.submit(hold_slot)
        try:
            assert entered.wait(timeout=5)
            with limits.admit("ops", 1, 2, 1) as rejection:
                assert rejection == CONCURRENCY_LIMIT_ERROR
            with limits.admit("other", 1, 2, 1) as rejection:
                assert rejection is None
        finally:
            release.set()
        with pytest.raises(RuntimeError, match="transport failed"):
            job.result(timeout=5)

    with limits.admit("ops", 1, 2, 1) as rejection:
        assert rejection is None
    with limits.admit("ops", 1, 2, 1) as rejection:
        assert rejection == RATE_LIMIT_ERROR


def test_retries_and_manual_resends_share_rule_budget(tmp_path):
    now = 0.0
    attempts = []

    def advance(seconds):
        nonlocal now
        now += seconds

    def send(request):
        name = request.headers["X-HookScope-Forward"]
        attempts.append(name)
        return httpx.Response(503 if name == "limited" and now < 1 else 200)

    rules = [
        ForwardRule("limited", TARGET, retry=RetryPolicy(3, 0.25, 1), rate_per_second=1),
        ForwardRule("other", TARGET),
    ]
    store = EventStore(str(tmp_path / "events.db"))
    with httpx.Client(transport=httpx.MockTransport(send)) as http:
        app = create_app(
            store=store,
            secrets={},
            http_client=http,
            rules=rules,
            clock=lambda: now,
            sleep=advance,
            admin_password="",
        )
        with TestClient(app) as client:
            event_id = client.post("/hooks/generic", content=b"{}").json()["id"]
            wait_for_forwards(store, event_id, 3)
            assert attempts == ["limited", "other"]
            rows = client.get(f"/api/events/{event_id}/forwards").json()
            assert [row["error"] for row in rows if row["rule"] == "limited"][-1] == RATE_LIMIT_ERROR
            assert any(
                row["rule"] == "limited" and row["error"] == RATE_LIMIT_ERROR
                for row in client.get("/api/dead-letters").json()
            )
            resend = f"/api/events/{event_id}/forwards/limited/resend"
            assert client.post(resend).status_code == 202
            wait_for_forwards(store, event_id, 4)
            assert client.get(f"/api/events/{event_id}/forwards").json()[-1]["error"] == RATE_LIMIT_ERROR
            assert attempts == ["limited", "other"]
            advance(1)
            assert client.post(resend).status_code == 202
            wait_for_forwards(store, event_id, 5)
            assert client.get(f"/api/events/{event_id}/forwards").json()[-1]["status_code"] == 200
            assert attempts == ["limited", "other", "limited"]


def test_limits_round_trip_through_stored_rules_api(tmp_path, monkeypatch):
    monkeypatch.delenv("HOOKSCOPE_RULES", raising=False)
    app = create_app(store=EventStore(str(tmp_path / "events.db")), admin_password="")
    fields = {"rate_per_second": 2.5, "burst": 4, "max_concurrency": 2}
    with TestClient(app) as client:
        result = client.post("/api/rules", json={"name": "ops", "target_url": TARGET, **fields})
        assert result.status_code == 201
        for response in (result.json(), client.get("/api/rules").json()[0]):
            assert {key: response[key] for key in fields} == fields
        exported = client.get("/api/rules/export").json()["rules"][0]
        assert parse_rules([exported])[0].to_dict() == exported
