import base64
import hmac
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from hookscope.main import create_app
from hookscope.replay import FORWARD_SIGNATURE_HEADER, replay_event
from hookscope.rules import InvalidRuleError, forward_attempts, forward_event, parse_rules
from hookscope.store import EventStore

KEY_NAME = "HOOKSCOPE_FORWARD_TEST_SIGNING_KEY"
REFERENCE = "${env:HOOKSCOPE_FORWARD_TEST_SIGNING_KEY}"
RULE = {"name": "billing", "target_url": "https://receiver.test/hook"}
BODY = b'{"amount": 42 }\r\n'
EVENT = {
    "id": 1,
    "source": "generic",
    "headers": {"x-hookscope-signature": "incoming", "Content-Type": "application/json"},
    "body": '{"amount":42}',
    "body_base64": base64.b64encode(BODY).decode("ascii"),
    "verification": "valid",
    "received_at": "2026-01-01T00:00:00+00:00",
}


@pytest.mark.parametrize("mode", [{}, {"format": "slack"}, {"transform": {"total": "$.amount"}}])
def test_signs_the_body_received_by_the_target(mode, monkeypatch):
    monkeypatch.setenv(KEY_NAME, "synthetic-key")
    monkeypatch.setattr("hookscope.rules.time", SimpleNamespace(time=lambda: 1800000000.75))
    rule = parse_rules([{**RULE, **mode, "signing_secret": REFERENCE}])[0]

    def receive(request):
        timestamp, version = request.headers[FORWARD_SIGNATURE_HEADER].split(",")
        assert timestamp == "t=1800000000"
        expected = hmac.new(b"synthetic-key", b"1800000000." + request.content, "sha256").hexdigest()
        assert version == f"v1={expected}"
        assert len(request.headers.get_list(FORWARD_SIGNATURE_HEADER)) == 1
        if "transform" in mode:
            assert json.loads(request.content) == {"total": 42}
        elif "format" in mode:
            assert "text" in json.loads(request.content)
        else:
            assert request.content == BODY
        return httpx.Response(200, text=request.headers[FORWARD_SIGNATURE_HEADER])

    with httpx.Client(transport=httpx.MockTransport(receive)) as http:
        result = forward_event(EVENT, rule, http)
    assert result.status_code == 200
    assert result.response_body == ""


def test_retry_resolves_key_and_timestamp_again_without_following_redirects(monkeypatch):
    times = iter((1800000000, 1800000001))
    monkeypatch.setattr("hookscope.rules.time", SimpleNamespace(time=lambda: next(times)))
    monkeypatch.setenv(KEY_NAME, "first-key")
    rule = parse_rules([{**RULE, "signing_secret": REFERENCE, "retry": 2}])[0]
    seen = []

    def receive(request):
        assert request.url.host == "receiver.test"
        seen.append(request.headers[FORWARD_SIGNATURE_HEADER])
        if len(seen) == 1:
            monkeypatch.setenv(KEY_NAME, "rotated-key")
            return httpx.Response(503)
        return httpx.Response(307, headers={"Location": "https://other.test/redirect"})

    with httpx.Client(transport=httpx.MockTransport(receive), follow_redirects=True) as http:
        assert [result.status_code for _, result, _ in forward_attempts(EVENT, rule, http)] == [503, 307]
    for header, (timestamp, key) in zip(seen, [(1800000000, b"first-key"), (1800000001, b"rotated-key")]):
        digest = hmac.new(key, str(timestamp).encode() + b"." + BODY, "sha256").hexdigest()
        assert header == f"t={timestamp},v1={digest}"


@pytest.mark.parametrize("value", [True, "", "literal-secret", "${env:OTHER_KEY}", "prefix " + REFERENCE])
def test_rule_accepts_only_a_dedicated_environment_reference(value):
    with pytest.raises(InvalidRuleError, match="signing_secret") as error:
        parse_rules([{**RULE, "signing_secret": value}])
    assert "literal-secret" not in str(error.value)


@pytest.mark.parametrize("key", [None, ""])
def test_missing_key_fails_before_request_is_sent(key, monkeypatch):
    if key is None:
        monkeypatch.delenv(KEY_NAME, raising=False)
    else:
        monkeypatch.setenv(KEY_NAME, key)
    rule = parse_rules([{**RULE, "signing_secret": REFERENCE}])[0]

    def unexpected(_):
        pytest.fail("request reached transport")

    with httpx.Client(transport=httpx.MockTransport(unexpected)) as http:
        result = forward_event(EVENT, rule, http)
    assert result.status_code is None
    assert result.error == "forward signing secret is missing or invalid"


def test_unsigned_forwards_and_replays_strip_existing_forward_signatures():
    rule = parse_rules([{**RULE, "signing_secret": None}])[0]
    assert "signing_secret" not in rule.to_dict()

    def receive(request):
        assert FORWARD_SIGNATURE_HEADER not in request.headers
        return httpx.Response(200)

    with httpx.Client(
        headers={FORWARD_SIGNATURE_HEADER: "client-default"}, transport=httpx.MockTransport(receive)
    ) as http:
        assert forward_event(EVENT, rule, http).ok
        assert replay_event(EVENT, RULE["target_url"], http).ok


def test_signed_rule_round_trips_and_preview_works_without_the_key(tmp_path, monkeypatch):
    monkeypatch.delenv("HOOKSCOPE_RULES", raising=False)
    monkeypatch.delenv(KEY_NAME, raising=False)
    store = EventStore(str(tmp_path / "events.db"))
    event_id = store.add("generic", {}, EVENT["body"], "valid", "")
    with TestClient(create_app(store=store, admin_password="")) as client:
        response = client.post("/api/rules", json={**RULE, "signing_secret": REFERENCE})
        assert response.status_code == 201
        assert response.json()["signing_secret"] == REFERENCE
        assert REFERENCE in client.get("/api/rules/export").text
        assert REFERENCE in client.get("/api/rule-history").text
    assert store.stored_rules()[0]["signing_secret"] == REFERENCE

    with TestClient(create_app(store=store, admin_password="")) as client:
        preview = client.post(f"/api/events/{event_id}/rule-preview", json={"rule": "billing"})
        assert preview.status_code == 200
        request = preview.json()["request"]
        assert ["x-hookscope-signature", "[redacted]"] in request["headers"]
        assert "x-hookscope-signature" in request["redacted_headers"]
        assert REFERENCE not in preview.text
