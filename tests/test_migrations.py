import hashlib
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from hookscope import migrations
from hookscope.store import EventStore


def test_concurrent_startup_records_baseline_once(tmp_path):
    path = str(tmp_path / "events.db")

    def start(_):
        return EventStore(path, journal_mode="delete")

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(start, range(2))

    event_id = first.add("generic", {}, "{}", "no_secret", "")
    assert second.get(event_id)["body"] == "{}"
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT version FROM schema_version").fetchall() == [(1,), (2,), (3,)]


def test_failed_migration_rolls_back_schema_data_and_version(tmp_path, monkeypatch):
    path = str(tmp_path / "events.db")
    event_id = EventStore(path).add("generic", {}, "original", "no_secret", "")
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE schema_version")
    original = migrations.MIGRATIONS

    def fail_upgrade(conn):
        original[0](conn)
        conn.execute("ALTER TABLE events ADD COLUMN temporary_column TEXT")
        conn.execute("UPDATE events SET body = 'changed'")
        raise sqlite3.OperationalError("simulated migration failure")

    with monkeypatch.context() as patch:
        patch.setattr(migrations, "MIGRATIONS", (fail_upgrade,))
        with pytest.raises(sqlite3.OperationalError, match="simulated migration failure"):
            EventStore(path)

    with closing(sqlite3.connect(path)) as conn:
        assert "temporary_column" not in {row[1] for row in conn.execute("PRAGMA table_info(events)")}
        assert conn.execute("SELECT body FROM events WHERE id = ?", (event_id,)).fetchone() == ("original",)
        assert conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'schema_version'").fetchone() is None
    assert EventStore(path).get(event_id)["body"] == "original"


def test_newer_schema_is_rejected(tmp_path):
    path = str(tmp_path / "events.db")
    EventStore(path)
    newer = len(migrations.MIGRATIONS) + 1
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("INSERT INTO schema_version (version) VALUES (?)", (newer,))

    with pytest.raises(RuntimeError, match=f"SQLite schema version {newer} is newer"):
        EventStore(path)


def test_upgrade_from_version_one_adds_hashed_token_storage(tmp_path, monkeypatch):
    path = str(tmp_path / "events.db")
    with monkeypatch.context() as patch:
        patch.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:1])
        event_id = EventStore(path).add("generic", {}, "existing", "no_secret", "")

    store = EventStore(path)
    assert store.get(event_id)["body"] == "existing"
    token_id, token = store.create_api_token()

    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute(
            "SELECT token_id, token_digest, revoked_at FROM api_tokens"
        ).fetchone() == (token_id, hashlib.sha256(token.encode()).hexdigest(), None)
    assert EventStore(path).active_api_token_id(token) == token_id


def test_upgrade_from_version_two_assigns_read_scope(tmp_path, monkeypatch):
    path = str(tmp_path / "events.db")
    with monkeypatch.context() as patch:
        patch.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:2])
        EventStore(path)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executemany(
            "INSERT INTO api_tokens (token_id, token_digest, revoked_at) VALUES (?, ?, ?)",
            [
                ("active", hashlib.sha256(b"hs_existing").hexdigest(), None),
                ("revoked", hashlib.sha256(b"hs_revoked").hexdigest(), "2025-01-01"),
            ],
        )

    store = EventStore(path)
    assert store.active_api_token("hs_existing").scope == "read"
    assert store.active_api_token("hs_revoked") is None
