import time


def wait_for_forwards(store, event_id, count=1):
    """Wait for the worker to commit the expected attempts for this event."""
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if len(store.list_forwards(event_id)) >= count:
            return
        time.sleep(0.01)
    raise AssertionError(f"event {event_id} did not record {count} forward attempt(s)")
