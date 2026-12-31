"""Behavior shared by all implementations of the Storage protocol."""

import base64
import json
import os
import time
from collections.abc import Iterator
from pathlib import Path
from uuid import uuid4

import pytest

from hookscope.rules import ForwardRule
from hookscope.storage import EventRecord, RuleDefinition, Storage
from hookscope.store import EventStore

TARGET = "https://example.test/tickets"


STORAGE_BACKENDS = ["sqlite"]
if os.environ.get("HOOKSCOPE_TEST_POSTGRES_URL"):
    STORAGE_BACKENDS.append("postgres")


@pytest.fixture(params=STORAGE_BACKENDS)
def storage(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Storage]:
    if request.param == "sqlite":
        yield EventStore(str(tmp_path / "events.db"))
        return

    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    from hookscope.postgres import PostgresStore, postgres_pool

    # The store uses a fixed schema name, so each test needs its own database.
    dsn = os.environ["HOOKSCOPE_TEST_POSTGRES_URL"]
    database = f"hookscope_contract_{uuid4().hex}"
    identifier = sql.Identifier(database)
    with psycopg.connect(dsn, autocommit=True, connect_timeout=5) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(identifier))
        try:
            with postgres_pool(make_conninfo(dsn, dbname=database)) as pool:
                yield PostgresStore(pool)
        finally:
            conn.execute(sql.SQL("DROP DATABASE {}").format(identifier))


@pytest.fixture
def rule() -> RuleDefinition:
    return ForwardRule("support", TARGET).to_dict()


def test_capture_round_trip_and_duplicate_scope(storage: Storage, rule: RuleDefinition):
    raw = b"\xff\x00"
    selected = []

    def select(event: EventRecord) -> list[RuleDefinition]:
        selected.append(event)
        return [rule]

    original = storage.add(
        "github",
        {"authorization": "example", "content-type": "application/octet-stream"},
        raw.decode(errors="replace"),
        "valid",
        "",
        raw_body=raw,
        request_id="request-1",
        delivery_id="provider-1",
        select_deliveries=select,
    )
    duplicate = storage.add(
        "github", {}, "retry", "valid", "", delivery_id="provider-1", select_deliveries=select
    )
    other_source = storage.add("stripe", {}, "other source", "valid", "", delivery_id="provider-1")
    diagnosis = {"cause": "missing_signature", "detail": "Signature required"}
    rejected = storage.add(
        "github",
        {},
        "rejected",
        "unsigned",
        "missing signature",
        diagnosis=diagnosis,
        delivery_id="provider-1",
        select_deliveries=select,
    )

    event = storage.get(original)
    assert event is not None
    assert selected == [event]
    assert event["headers"] == {"authorization": "[redacted]", "content-type": "application/octet-stream"}
    assert event["request_id"] == "request-1"
    assert event["body_base64"] == base64.b64encode(raw).decode()
    assert event["duplicate_of"] is None
    assert [(e["id"], e["duplicate_of"]) for e in storage.list(duplicates_only=True)] == [
        (duplicate, original),
    ]
    events = {e["id"]: e for e in storage.list()}
    assert events[other_source]["duplicate_of"] is None
    assert events[rejected]["duplicate_of"] is None
    assert events[rejected]["diagnosis"] == diagnosis
    assert set(storage.delivery_counts()) == {
        ("github", "valid", 2),
        ("stripe", "valid", 1),
        ("github", "unsigned", 1),
    }
    assert storage.failure_counts() == [("github", "missing_signature", 1)]
    assert storage.queue_depth() == 1


def test_failed_selection_rolls_back_capture(storage: Storage):
    def reject(_event: EventRecord) -> list[RuleDefinition]:
        raise RuntimeError("selection failed")

    with pytest.raises(RuntimeError, match="selection failed"):
        storage.add("github", {}, "payload", "valid", "", select_deliveries=reject)

    assert storage.count() == 0
    assert storage.queue_depth() == 0
    storage.check_writable()


def test_event_filters_and_cursor(storage: Storage):
    first = storage.add("github", {}, "alpha%_beta", "valid", "")
    lookalike = storage.add("github", {}, "alphaXXbeta", "valid", "")
    newest = storage.add("github", {"x-label": "ALPHA%_BETA"}, "other body", "valid", "")
    storage.add("stripe", {}, "alpha%_beta", "valid", "")
    storage.add("github", {}, "alpha%_beta", "invalid", "signature mismatch")

    filters = {"source": "github", "q": "Alpha%_Beta", "verification": "valid"}
    page = storage.list(limit=1, **filters)
    assert [event["id"] for event in page] == [newest]
    assert [event["id"] for event in storage.list(before_id=page[0]["id"], **filters)] == [first]
    assert [event["id"] for event in storage.list(source="github", q="XX")] == [lookalike]


def test_rule_changes_and_atomic_write(storage: Storage, rule: RuleDefinition):
    updated = {**rule, "target_url": "https://example.test/new"}
    assert storage.save_rule(rule, actor="admin_basic")
    assert not storage.save_rule(updated, overwrite=False)
    with pytest.raises(ValueError, match="actor"):
        storage.replace_rule(updated, actor="unknown")
    assert storage.stored_rules() == [rule]
    assert len(storage.rule_history("support")) == 1

    assert storage.replace_rule(updated, actor="admin_bearer")
    assert storage.delete_rule("support")
    assert storage.stored_rules() == []
    history = storage.rule_history("support", limit=2)
    assert [(change["actor"], change["before"], change["after"]) for change in history] == [
        ("programmatic", updated, None),
        ("admin_bearer", rule, updated),
    ]
    (created,) = storage.rule_history("support", before_id=history[-1]["id"])
    assert (created["actor"], created["before"], created["after"]) == ("admin_basic", None, rule)


def test_delivery_claim_and_attempt_history(storage: Storage, rule: RuleDefinition):
    event_id = storage.add("github", {}, "payload", "valid", "", select_deliveries=lambda _: [rule])
    now = time.time()
    (job,) = storage.claim_deliveries("worker-1", now, 120, event_id)
    assert isinstance(job, dict)
    assert (job["event_id"], job["attempt"]) == (event_id, 0)
    assert job["rule_definition"] is not None
    assert json.loads(job["rule_definition"]) == rule
    assert storage.claim_deliveries("worker-2", now, 120, event_id) == []
    assert not storage.renew_deliveries("worker-2", 120)
    assert storage.renew_deliveries("worker-1", 120)
    storage.release_deliveries("worker-1")
    (reclaimed,) = storage.claim_deliveries("worker-2", time.time(), 120, event_id)
    assert reclaimed["id"] == job["id"]
    assert (
        storage.add_forward(
            event_id,
            "support",
            TARGET,
            200,
            5,
            delivery_state="completed",
            delivery_claim=(job["id"], "worker-1"),
        )
        is None
    )
    assert storage.list_forwards(event_id) == []

    retry_at = time.time() + 600
    first_attempt = storage.add_forward(
        event_id,
        "support",
        TARGET,
        503,
        5,
        "unavailable",
        delivery_state="pending",
        delivery_claim=(job["id"], "worker-2"),
        delivery_next_attempt_at=retry_at,
    )
    assert first_attempt is not None
    assert storage.queue_depth() == 1
    assert storage.claim_deliveries("worker-3", retry_at - 1, 120, event_id) == []
    (retried,) = storage.claim_deliveries("worker-3", retry_at, 120, event_id)
    assert (retried["id"], retried["attempt"]) == (job["id"], 1)
    second_attempt = storage.add_forward(
        event_id,
        "support",
        TARGET,
        204,
        6,
        attempt=2,
        delivery_state="completed",
        delivery_claim=(job["id"], "worker-3"),
    )
    assert second_attempt is not None
    attempts = storage.list_forwards(event_id)
    assert [(f["id"], f["attempt"], f["status_code"]) for f in attempts] == [
        (first_attempt, 1, 503),
        (second_attempt, 2, 204),
    ]
    assert storage.latest_forwards() == [attempts[-1]]
    assert storage.forwards_by_event([event_id]) == {event_id: attempts}
    assert set(storage.forward_counts()) == {("support", "failure", 1), ("support", "success", 1)}
    assert storage.dead_letter_candidates() == []
    assert storage.queue_depth() == 0


def test_purge_cascades_and_protects_active_deliveries(storage: Storage, rule: RuleDefinition):
    old = storage.add("github", {}, "old", "valid", "")
    storage.add_forward(old, "support", TARGET, 200, 5)
    active = storage.add("github", {}, "active", "valid", "", select_deliveries=lambda _: [rule])
    recent = storage.add("github", {}, "recent", "valid", "")

    assert storage.purge(keep_last=1, protect_active_deliveries=True) == 1
    assert storage.get(old) is None
    assert storage.list_forwards(old) == []
    assert [event["id"] for event in storage.list()] == [recent, active]
    assert storage.queue_depth() == 1

    assert storage.purge(keep_last=1) == 1
    assert storage.count() == 1
    assert storage.get(active) is None
    assert storage.claim_deliveries("worker", time.time(), 120, active) == []
    assert storage.queue_depth() == 0


def test_dead_letter_resend_preserves_attempt_numbers(storage: Storage, rule: RuleDefinition):
    event_id = storage.add("github", {}, "payload", "valid", "", select_deliveries=lambda _: [rule])
    (job,) = storage.claim_deliveries("worker", time.time(), 120, event_id)
    attempt_id = storage.add_forward(
        event_id,
        "support",
        TARGET,
        None,
        10,
        "timeout",
        delivery_state="dead_letter",
        delivery_claim=(job["id"], "worker"),
    )
    (failed,) = storage.dead_letter_candidates()
    assert (failed["id"], failed["delivery_state"], failed["delivery_attempt"]) == (
        attempt_id,
        "dead_letter",
        1,
    )

    now = time.time()
    resend_id = storage.enqueue_resend(event_id, rule, now)
    assert isinstance(resend_id, int)
    assert storage.enqueue_resend(event_id, rule, now) == "delivery_in_progress"
    (resend,) = storage.claim_deliveries("resend", now, 120, event_id)
    assert (resend["id"], resend["attempt"]) == (resend_id, 1)
    assert (
        storage.add_forward(
            event_id,
            "support",
            TARGET,
            200,
            8,
            attempt=2,
            delivery_state="completed",
            delivery_claim=(resend_id, "resend"),
        )
        is not None
    )
    assert [attempt["attempt"] for attempt in storage.list_forwards(event_id)] == [1, 2]
    assert storage.dead_letter_candidates() == []


def test_api_token_creation_lookup_and_revocation(storage: Storage):
    token_id, token = storage.create_api_token()
    other_id, other_token = storage.create_api_token(scope="replay")

    assert token_id != other_id
    assert token != other_token
    assert storage.active_api_token_id(token) == token_id
    assert storage.active_api_token_id(other_token) == other_id
    assert {entry.token_id: (entry.scope, entry.revoked) for entry in storage.list_api_tokens()} == {
        token_id: ("read", False),
        other_id: ("replay", False),
    }
    assert storage.active_api_token(token).scope == "read"
    assert storage.active_api_token(other_token).scope == "replay"
    assert storage.active_api_token_id(token_id) is None
    assert storage.active_api_token_id(token + "-invalid") is None

    assert storage.revoke_api_token(token) is False
    assert storage.revoke_api_token(token_id) is True
    assert storage.revoke_api_token(token_id) is False
    assert {entry.token_id: entry.revoked for entry in storage.list_api_tokens()} == {
        token_id: True,
        other_id: False,
    }
    assert storage.active_api_token(token) is None
    assert storage.active_api_token_id(token) is None
    assert storage.active_api_token_id(other_token) == other_id
