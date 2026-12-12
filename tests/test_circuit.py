from concurrent.futures import ThreadPoolExecutor
from threading import Event

import httpx
from fastapi.testclient import TestClient

from hookscope.circuit import CIRCUIT_OPEN_ERROR, CircuitBreaker
from hookscope.main import create_app
from hookscope.replay import ReplayResult
from hookscope.rules import ForwardRule, RetryPolicy, status_is_retryable
from hookscope.store import EventStore
from tests.delivery_helpers import wait_for_forwards

TARGET = "https://receiver.test/webhook"


def test_only_one_probe_can_run_and_a_failed_probe_restarts_cooldown():
    now = 0.0
    circuit = CircuitBreaker(lambda: now, status_is_retryable)

    def failure():
        return ReplayResult(TARGET, 503, 1)

    for _ in range(5):
        assert circuit.send(TARGET, failure).status_code == 503

    probe_started = Event()
    finish_probe = Event()

    def probe():
        probe_started.set()
        assert finish_probe.wait(timeout=5)
        return failure()

    now = 30
    with ThreadPoolExecutor(max_workers=1) as workers:
        result = workers.submit(circuit.send, TARGET, probe)
        try:
            assert probe_started.wait(timeout=5)
            assert circuit.snapshot([TARGET]) == {TARGET: "half_open"}
            assert circuit.send(TARGET, failure).error == CIRCUIT_OPEN_ERROR
            other = "https://other.test/webhook"
            assert circuit.send(other, lambda: ReplayResult(other, 200, 1)).ok
        finally:
            finish_probe.set()
        assert result.result(timeout=5).status_code == 503

    now = 59
    assert circuit.send(TARGET, failure).error == CIRCUIT_OPEN_ERROR
    now = 60
    assert circuit.send(TARGET, lambda: ReplayResult(TARGET, 200, 1)).ok
    for _ in range(4):
        assert circuit.send(TARGET, failure).status_code == 503
    assert circuit.send(TARGET, lambda: ReplayResult(TARGET, 400, 1)).status_code == 400
    assert circuit.send(TARGET, failure).status_code == 503


def test_rule_retries_and_manual_resend_share_the_target_circuit(tmp_path):
    now = 0.0
    statuses = iter([503, 429, 500, 503, 503, 200, 200])
    requests = []

    def send(request):
        requests.append(request.headers["x-hookscope-forward"])
        return httpx.Response(next(statuses))

    def advance(seconds):
        nonlocal now
        now += seconds

    rules = [ForwardRule("first", TARGET, retry=RetryPolicy(8, 1, 1)), ForwardRule("second", TARGET)]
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
            event = client.post("/hooks/generic", content=b"{}").json()["id"]
            wait_for_forwards(store, event, 6)
            assert requests == ["first", "second", "first", "first", "first"]
            history = client.get(f"/api/events/{event}/forwards").json()
            assert len(history) == 6
            assert history[-1]["error"] == CIRCUIT_OPEN_ERROR
            assert history[-1]["status_code"] is None
            assert any(
                row["rule"] == "first" and row["error"] == CIRCUIT_OPEN_ERROR
                for row in client.get("/api/dead-letters").json()
            )

            resend = f"/api/events/{event}/forwards/first/resend"
            assert client.post(resend).status_code == 202
            wait_for_forwards(store, event, 7)
            history = client.get(f"/api/events/{event}/forwards").json()
            assert history[-1]["error"] == CIRCUIT_OPEN_ERROR
            assert history[-1]["status_code"] is None
            assert len(requests) == 5
            now += 30
            for count in (8, 9):
                assert client.post(resend).status_code == 202
                wait_for_forwards(store, event, count)
                history = client.get(f"/api/events/{event}/forwards").json()
                assert history[-1]["status_code"] == 200
            assert requests[-2:] == ["first", "first"]


def test_dashboard_and_metrics_report_shared_circuit_without_sending(tmp_path):
    now = 0
    calls = []
    target = TARGET + "?token=sample-private-value"
    other = "https://other.test/webhook"

    def send(request):
        calls.append(request.url)
        return httpx.Response(503 if len(calls) <= 5 else 200)

    rules = [
        ForwardRule("first", target),
        ForwardRule("second", target, enabled=False),
        ForwardRule("other", other, enabled=False),
    ]
    store = EventStore(str(tmp_path / "events.db"))

    with httpx.Client(transport=httpx.MockTransport(send)) as http:
        app = create_app(
            store=store,
            secrets={},
            http_client=http,
            rules=rules,
            clock=lambda: now,
            admin_password="",
        )
        with TestClient(app) as client:
            def check_state(current):
                page = client.get("/rules").text
                metrics = client.get("/metrics").text
                assert "# TYPE hookscope_forward_circuit_state gauge" in metrics
                assert "sample-private-value" not in metrics
                for rule, expected in (("first", current), ("second", current), ("other", "closed")):
                    card = page.split(f'data-rule-name="{rule}"', 1)[1].split("</details>", 1)[0]
                    assert f'data-circuit-state="{expected}"' in card
                    for state in ("closed", "open", "half_open"):
                        sample = f'hookscope_forward_circuit_state{{rule="{rule}",state="{state}"}}'
                        assert f"{sample} {int(state == expected)}" in metrics.splitlines()

            check_state("closed")
            assert not calls
            for _ in range(5):
                received = client.post("/hooks/generic", content=b"{}")
                assert received.status_code < 300
                wait_for_forwards(store, received.json()["id"])

            check_state("open")
            now += 30
            check_state("half_open")
            check_state("half_open")
            assert len(calls) == 5

            received = client.post("/hooks/generic", content=b"{}")
            assert received.status_code < 300
            wait_for_forwards(store, received.json()["id"])
            check_state("closed")
            assert len(calls) == 6
