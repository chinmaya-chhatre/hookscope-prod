"""Provider retries are captured without scheduling duplicate automatic forwards."""

import hashlib
import hmac
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import httpx
from fastapi.testclient import TestClient

from hookscope.main import create_app
from hookscope.rules import ForwardRule
from hookscope.store import EventStore
from tests.delivery_helpers import wait_for_forwards

BODY = b'{"action":"opened"}'
SECRET = "sample-secret"


def test_duplicate_is_recorded_without_forwarding(tmp_path):
    attempts = []

    def target(request):
        attempts.append(request.content)
        return httpx.Response(200)

    signature = hmac.new(SECRET.encode(), BODY, hashlib.sha256).hexdigest()
    headers = {"X-GitHub-Delivery": "same-id", "X-Hub-Signature-256": "sha256=" + signature}
    store = EventStore(str(tmp_path / "events.db"))
    with httpx.Client(transport=httpx.MockTransport(target)) as outgoing:
        app = create_app(
            store=store,
            secrets={"github": SECRET},
            rules=[ForwardRule("all", "http://sink.test/")],
            http_client=outgoing,
            admin_password=None,
        )
        with TestClient(app) as client:
            rejected = client.post(
                "/hooks/github", content=BODY, headers=headers | {"X-Hub-Signature-256": "sha256=bad"}
            )
            original = client.post("/hooks/github", content=BODY, headers=headers)
            repeat = client.post("/hooks/github", content=BODY, headers=headers)
            assert rejected.status_code == 401
            assert original.status_code == repeat.status_code == 202
            assert original.json()["forwarded_to"] == ["all"]
            assert repeat.json()["forwarded_to"] == []
            original_id, repeat_id = original.json()["id"], repeat.json()["id"]
            event = client.get(f"/api/events/{repeat_id}").json()
            assert event["duplicate_of"] == original_id
            assert event["delivery_id"] == "same-id"
            assert event["body"] == BODY.decode()
            assert [row["duplicate_of"] for row in client.get("/api/events").json()] == [
                original_id,
                None,
                None,
            ]
            assert client.get(f"/api/events/{repeat_id}/forwards").json() == []
            wait_for_forwards(store, original_id)
            assert attempts == [BODY]
            assert len(store.list_forwards(original_id)) == 1


def test_lookup_scopes_source_and_verification_and_requires_a_provider_id(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    unverified = store.add("github", {}, "", "no_secret", "", delivery_id="same")
    verified = store.add("github", {}, "", "valid", "", delivery_id="same")
    shopify = store.add("shopify", {}, "", "valid", "", delivery_id="same")
    anonymous = [store.add("github", {}, "", "valid", "") for _ in range(2)]
    assert all(
        store.get(event_id)["duplicate_of"] is None
        for event_id in [unverified, verified, shopify, *anonymous]
    )
    repeat = store.add("github", {}, "", "valid", "", delivery_id="same")
    assert store.get(repeat)["duplicate_of"] == verified
    store.purge(keep_last=1)
    another_repeat = store.add("github", {}, "", "valid", "", delivery_id="same")
    assert store.get(verified) is None
    assert store.get(another_repeat)["duplicate_of"] == verified


def test_parallel_writers_choose_one_original(tmp_path):
    path = str(tmp_path / "events.db")
    stores = [EventStore(path) for _ in range(5)]
    gate = Barrier(len(stores))

    def capture(store):
        gate.wait(timeout=5)
        return store.add("github", {}, "{}", "valid", "", delivery_id="concurrent")

    with ThreadPoolExecutor(max_workers=len(stores)) as pool:
        event_ids = sorted(pool.map(capture, stores))
    assert {row["id"]: row["duplicate_of"] for row in stores[0].list()} == {
        event_ids[0]: None,
        **dict.fromkeys(event_ids[1:], event_ids[0]),
    }


def test_migration_preserves_prior_captures_as_deduplication_evidence(tmp_path):
    path = str(tmp_path / "events.db")
    store = EventStore(path)
    original = store.add("github", {}, "{}", "valid", "", delivery_id="historical")
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE schema_version")
        conn.execute("DROP INDEX events_delivery_lookup")
        conn.execute("ALTER TABLE events DROP COLUMN duplicate_of")

    migrated = EventStore(path)
    assert migrated.get(original)["duplicate_of"] is None
    repeat = migrated.add("github", {}, "{}", "valid", "", delivery_id="historical")
    assert migrated.get(repeat)["duplicate_of"] == original
