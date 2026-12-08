import httpx
import pytest
from fastapi.testclient import TestClient

from hookscope.main import create_app
from hookscope.rules import InvalidRuleError, matching_rules, parse_rules
from hookscope.store import EventStore
from tests.delivery_helpers import wait_for_forwards

TARGET = "https://receiver.test/webhook"


def definition(name, **fields):
    return {"name": name, "target_url": TARGET, **fields}


@pytest.mark.parametrize(
    "fields",
    [
        {"priority": True},
        {"priority": 1.5},
        {"priority": "1"},
        {"priority": None},
        {"stop": 1},
        {"stop": "true"},
        {"stop": None},
    ],
)
def test_rule_order_fields_are_strict(fields):
    field = next(iter(fields))
    with pytest.raises(InvalidRuleError, match=field):
        parse_rules([definition("invalid", **fields)])


def test_rule_selection_preserves_ties_and_stops_only_on_a_match():
    rules = parse_rules([
        definition("default"),
        definition("wrong-source", priority=12, stop=True, source="github"),
        definition("paused", priority=11, stop=True, enabled=False),
        definition("first", priority=10),
        definition("second", priority=10),
        definition("last", priority=10, stop=True),
        definition("after-stop", priority=10),
        definition("low", priority=-1),
    ])
    event = {"source": "generic", "verification": "no_secret", "body": "{}"}
    assert [rule.name for rule in matching_rules(event, iter(rules))] == ["first", "second", "last"]
    assert matching_rules({**event, "verification": "invalid"}, rules) == []


def test_stored_rule_order_controls_delivery_and_preview(tmp_path, monkeypatch):
    monkeypatch.delenv("HOOKSCOPE_RULES", raising=False)
    store = EventStore(str(tmp_path / "events.db"))
    attempts = []

    def send(request):
        attempts.append(request.headers["X-HookScope-Forward"])
        return httpx.Response(503 if attempts[-1] == "specific" else 200)

    with httpx.Client(transport=httpx.MockTransport(send)) as http:
        app = create_app(store=store, http_client=http, secrets={}, admin_password="")
        with TestClient(app) as client:
            specific = definition("specific", priority=10, stop=True)
            for rule in (definition("default"), definition("audit", priority=20), specific):
                result = client.post("/api/rules", json=rule)
                assert result.status_code == 201
                if rule == specific:
                    assert result.json()["priority"] == 10
                    assert result.json()["stop"] is True
            exported = client.get("/api/rules/export").json()["rules"]
            by_name = {rule.name: rule for rule in parse_rules(exported)}
            assert by_name["specific"].priority == 10 and by_name["specific"].stop is True
            default = next(rule for rule in exported if rule["name"] == "default")
            assert "priority" not in default and "stop" not in default

            response = client.post("/hooks/generic", content=b"{}").json()
            assert response["forwarded_to"] == ["audit", "specific"]
            wait_for_forwards(store, response["id"], 2)
            assert attempts == ["audit", "specific"]
            preview = client.post(
                f"/api/events/{response['id']}/rule-preview", json={"rule": "default"}
            )
            assert preview.status_code == 200
            assert preview.json()["matches"] is False

            replacement = client.put("/api/rules/specific", json=definition("specific"))
            assert replacement.status_code == 200
            assert "priority" not in replacement.json() and "stop" not in replacement.json()
            response = client.post("/hooks/generic", content=b'{"next":true}').json()
            assert response["forwarded_to"] == ["audit", "default", "specific"]
            wait_for_forwards(store, response["id"], 3)
