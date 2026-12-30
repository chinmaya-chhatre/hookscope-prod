"""Transactional schema upgrades for SQLite databases."""

from __future__ import annotations

import sqlite3
import time

VERSION_1_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    source        TEXT NOT NULL,
    received_at   TEXT NOT NULL,
    headers       TEXT NOT NULL,
    body          TEXT NOT NULL,
    verification  TEXT NOT NULL,
    reason        TEXT NOT NULL DEFAULT '',
    -- The exact bytes, only for bodies that are not valid UTF-8 (``body`` is then lossy).
    body_base64   TEXT,
    -- X-Request-ID the sender supplied, or the one HookScope generated for the request.
    request_id    TEXT,
    -- Why a rejected delivery failed: JSON {"cause", "message", "fix"}, null when it was not rejected.
    diagnosis     TEXT,
    delivery_id   TEXT,
    duplicate_of  INTEGER
);

CREATE TABLE IF NOT EXISTS rules (
    name TEXT PRIMARY KEY,
    definition TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    before_definition TEXT,
    after_definition TEXT
);
CREATE INDEX IF NOT EXISTS rule_changes_name_id ON rule_changes(name, id);

CREATE TABLE IF NOT EXISTS deliveries (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        INTEGER NOT NULL REFERENCES events(id),
    rule            TEXT NOT NULL,
    attempt         INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    state           TEXT NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'leased', 'completed', 'dead_letter', 'expired')),
    next_attempt_at INTEGER NOT NULL,
    rule_definition TEXT,
    enqueued_at     REAL NOT NULL DEFAULT 0,
    expiry_reason   TEXT
);
CREATE INDEX IF NOT EXISTS deliveries_event_id ON deliveries(event_id);
CREATE INDEX IF NOT EXISTS deliveries_event_rule ON deliveries(event_id, rule, id DESC);
CREATE INDEX IF NOT EXISTS deliveries_pending_due
    ON deliveries(next_attempt_at, id) WHERE state = 'pending';

CREATE TABLE IF NOT EXISTS forwards (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id      INTEGER NOT NULL REFERENCES events(id),
    rule          TEXT NOT NULL,
    target_url    TEXT NOT NULL,
    forwarded_at  TEXT NOT NULL,
    status_code   INTEGER,
    elapsed_ms    INTEGER NOT NULL,
    error         TEXT NOT NULL DEFAULT '',
    attempt       INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS forwards_event_id ON forwards(event_id);
-- Date-range filters and age-based purging; per-source tabs list newest first.
CREATE INDEX IF NOT EXISTS events_received_at ON events(received_at);
CREATE INDEX IF NOT EXISTS events_source_id ON events(source, id);
"""


def _upgrade_to_version_1(conn: sqlite3.Connection) -> None:
    """Create missing tables and bring unversioned databases to the baseline."""
    statement = ""
    for line in VERSION_1_SCHEMA.splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            conn.execute(statement)
            statement = ""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(forwards)")}
    if "attempt" not in columns:
        conn.execute("ALTER TABLE forwards ADD COLUMN attempt INTEGER NOT NULL DEFAULT 1")
    delivery_columns = {row["name"] for row in conn.execute("PRAGMA table_info(deliveries)")}
    if "rule_definition" not in delivery_columns:
        conn.execute("ALTER TABLE deliveries ADD COLUMN rule_definition TEXT")
    if "lease_token" not in delivery_columns:
        conn.execute("ALTER TABLE deliveries ADD COLUMN lease_token TEXT")
    if "lease_expires_at" not in delivery_columns:
        conn.execute("ALTER TABLE deliveries ADD COLUMN lease_expires_at INTEGER")
    if "enqueued_at" not in delivery_columns:
        conn.execute("ALTER TABLE deliveries ADD COLUMN enqueued_at REAL NOT NULL DEFAULT 0")
        conn.execute(
            "UPDATE deliveries SET enqueued_at = ? WHERE state IN ('pending', 'leased')",
            (time.time(),),
        )
    if "expiry_reason" not in delivery_columns:
        conn.execute("ALTER TABLE deliveries ADD COLUMN expiry_reason TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS deliveries_active_age "
                 "ON deliveries(enqueued_at) WHERE state IN ('pending', 'leased')")
    conn.execute("CREATE INDEX IF NOT EXISTS deliveries_lease_due "
                 "ON deliveries(lease_expires_at) WHERE state = 'leased'")
    conn.execute("CREATE INDEX IF NOT EXISTS deliveries_lease_token "
                 "ON deliveries(lease_token) WHERE state = 'leased'")
    event_columns = {row["name"] for row in conn.execute("PRAGMA table_info(events)")}
    if "body_base64" not in event_columns:
        conn.execute("ALTER TABLE events ADD COLUMN body_base64 TEXT")
    if "request_id" not in event_columns:
        conn.execute("ALTER TABLE events ADD COLUMN request_id TEXT")
    if "diagnosis" not in event_columns:
        conn.execute("ALTER TABLE events ADD COLUMN diagnosis TEXT")
    if "delivery_id" not in event_columns:
        conn.execute("ALTER TABLE events ADD COLUMN delivery_id TEXT")
    if "duplicate_of" not in event_columns:
        conn.execute("ALTER TABLE events ADD COLUMN duplicate_of INTEGER")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS events_delivery_lookup "
        "ON events(source, delivery_id, verification, id) WHERE delivery_id IS NOT NULL"
    )


def _upgrade_to_version_2(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS api_tokens (
            token_id TEXT PRIMARY KEY NOT NULL,
            token_digest TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            revoked_at TEXT
        )
        """
    )


def _upgrade_to_version_3(conn: sqlite3.Connection) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(api_tokens)")}
    if "scope" in columns:
        return
    conn.execute(
        "ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'read' "
        "CHECK (scope IN ('read', 'replay', 'admin'))"
    )


# Append future upgrades in version order. The tuple index plus one is the version.
MIGRATIONS = (_upgrade_to_version_1, _upgrade_to_version_2, _upgrade_to_version_3)


def migrate(conn: sqlite3.Connection) -> None:
    """Apply pending migrations under one write lock. The caller commits on success."""
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY CHECK (version > 0))"
    )
    current = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()[0]
    if current > len(MIGRATIONS):
        raise RuntimeError(
            f"SQLite schema version {current} is newer than this HookScope supports ({len(MIGRATIONS)})"
        )
    for version, upgrade in enumerate(MIGRATIONS[current:], start=current + 1):
        upgrade(conn)
        conn.execute("INSERT INTO schema_version (version) VALUES (?)", (version,))
