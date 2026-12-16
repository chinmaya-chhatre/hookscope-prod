import json
import time

from hookscope.rules import ForwardRule
from hookscope.storage import Storage
from hookscope.store import EventStore


def test_sqlite_exposes_portable_event_and_delivery_records(tmp_path):
    storage: Storage = EventStore(str(tmp_path / "events.db"))
    assert isinstance(storage, Storage)
    rule = ForwardRule("support", "https://example.test/tickets").to_dict()
    event_id = storage.add(
        "github",
        {"authorization": "example"},
        "{}",
        "valid",
        "",
        select_deliveries=lambda event: [rule] if event["headers"]["authorization"] == "[redacted]" else [],
    )

    event = storage.get(event_id)
    assert event is not None
    assert event["headers"] == {"authorization": "[redacted]"}
    assert event["duplicate_of"] is None
    (job,) = storage.claim_deliveries("worker", time.time(), 30, event_id)
    assert isinstance(job, dict)
    assert job["event_id"] == event_id
    assert job["attempt"] == 0
    assert job["rule_definition"] is not None
    assert json.loads(job["rule_definition"]) == rule
    assert storage.claim_deliveries("other-worker", time.time(), 30, event_id) == []
