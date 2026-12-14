"""SQLite-backed storage for captured webhook events."""

from __future__ import annotations

import base64
import binascii
import json
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from typing import Literal

SCHEMA = """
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


JOURNAL_MODES = ("wal", "delete")
DEFAULT_BUSY_TIMEOUT_MS = 5000
DELIVERY_BATCH_SIZE = 16
SQLITE_UNIX_TIME = "CAST(strftime('%s', 'now') AS INTEGER)"


class EventStore:
    """SQLite storage for events and forward attempts.

    By default the database runs in WAL (write-ahead log) mode: readers, such as the dashboard
    and the API, no longer block the writer that stores a delivery, and a writer no longer blocks
    them. Writers still take turns, so a connection that finds the database busy waits up to
    ``busy_timeout_ms`` for its turn instead of failing at once with "database is locked".
    ``journal_mode="delete"`` keeps SQLite's classic rollback journal, which is what to use on a
    network filesystem, where WAL does not work.
    """

    def __init__(
        self,
        path: str,
        journal_mode: str = "wal",
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> None:
        if journal_mode not in JOURNAL_MODES:
            raise ValueError(f"journal_mode must be one of {', '.join(JOURNAL_MODES)}, got {journal_mode!r}")
        if busy_timeout_ms < 1:
            raise ValueError("busy_timeout_ms must be positive")
        self.path = path
        self.busy_timeout_ms = busy_timeout_ms
        self.wal = journal_mode == "wal"
        with self._connect() as conn:
            # The journal mode is stored in the database file; ask for it once. SQLite answers with
            # the mode it actually set, which differs when the filesystem cannot do WAL.
            self.journal_mode = conn.execute(f"PRAGMA journal_mode={journal_mode}").fetchone()[0].lower()
            conn.executescript(SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            _migrate(conn)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=self.busy_timeout_ms / 1000)
        if self.wal:
            # With a WAL, NORMAL still survives a crash of the process and only risks the last
            # few commits on a power cut, in exchange for not syncing the disk on every write.
            conn.execute("PRAGMA synchronous=NORMAL")
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def save_rule(
        self, definition: dict, *, overwrite: bool = True, actor: str = "programmatic"
    ) -> bool:
        """Validate and persist a named rule; file-rule precedence is applied by the loader."""
        rule = _validated_rule(definition)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            before = conn.execute(
                "SELECT definition FROM rules WHERE name = ?", (rule.name,)
            ).fetchone()
            cursor = conn.execute(
                "INSERT INTO rules (name, definition) VALUES (?, ?) "
                + ("ON CONFLICT(name) DO UPDATE SET definition = excluded.definition"
                   if overwrite else "ON CONFLICT(name) DO NOTHING"),
                (rule.name, json.dumps(rule.to_dict())),
            )
            if cursor.rowcount == 1:
                _record_rule_change(conn, rule.name, actor, before, rule.to_dict())
            return cursor.rowcount == 1

    def import_rules(self, definitions: list[dict], *, actor: str = "programmatic") -> bool:
        """Create a whole batch with history, or leave the database unchanged on conflict."""
        from .rules import InvalidRuleError, parse_rules

        if not definitions:
            raise InvalidRuleError("at least one rule is required")
        for definition in definitions:
            _validated_rule(definition)
        validated = parse_rules(definitions)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for rule in validated:
                if conn.execute("SELECT 1 FROM rules WHERE name = ?", (rule.name,)).fetchone():
                    return False
            for rule in validated:
                conn.execute(
                    "INSERT INTO rules (name, definition) VALUES (?, ?)",
                    (rule.name, json.dumps(rule.to_dict())),
                )
                _record_rule_change(conn, rule.name, actor, None, rule.to_dict())
        return True

    def replace_rule(self, definition: dict, *, actor: str = "programmatic") -> bool:
        """Replace an existing named definition atomically; never insert a missing rule."""
        rule = _validated_rule(definition)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            before = conn.execute(
                "SELECT definition FROM rules WHERE name = ?", (rule.name,)
            ).fetchone()
            cursor = conn.execute(
                "UPDATE rules SET definition = ? WHERE name = ?",
                (json.dumps(rule.to_dict()), rule.name),
            )
            if cursor.rowcount == 1:
                _record_rule_change(conn, rule.name, actor, before, rule.to_dict())
            return cursor.rowcount == 1

    def delete_rule(self, name: str, *, actor: str = "programmatic") -> bool:
        """Delete only a stored definition; captured events and forwards remain intact."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            before = conn.execute(
                "SELECT definition FROM rules WHERE name = ?", (name,)
            ).fetchone()
            cursor = conn.execute("DELETE FROM rules WHERE name = ?", (name,))
            if cursor.rowcount == 1:
                _record_rule_change(conn, name, actor, before, None)
            return cursor.rowcount == 1

    def rule_history(
        self, name: str | None = None, limit: int = 50, before_id: int | None = None
    ) -> list[dict]:
        """Newest committed changes first, including deleted and recreated names."""
        if type(limit) is not int or not 1 <= limit <= 501:
            raise ValueError("history limit must be from 1 to 501")
        if before_id is not None and (type(before_id) is not int or not 0 <= before_id < 2**63):
            raise ValueError("invalid history cursor")
        conditions, params = [], []
        if name is not None:
            conditions.append("name = ?")
            params.append(name)
        if before_id is not None:
            conditions.append("id < ?")
            params.append(before_id)
        query = "SELECT * FROM rule_changes"
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        with self._connect() as conn:
            rows = conn.execute(query + " ORDER BY id DESC LIMIT ?", [*params, limit]).fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "changed_at": row["changed_at"],
                "actor": row["actor"],
                "before": json.loads(row["before_definition"]) if row["before_definition"] else None,
                "after": json.loads(row["after_definition"]) if row["after_definition"] else None,
            }
            for row in rows
        ]

    def stored_rules(self) -> list[dict]:
        """Stored definitions in deterministic name order; invalid data fails on load."""
        with self._connect() as conn:
            rows = conn.execute("SELECT definition FROM rules ORDER BY name").fetchall()
        return [json.loads(row["definition"]) for row in rows]

    def add(
        self,
        source: str,
        headers: dict[str, str],
        body: str,
        verification: str,
        reason: str,
        raw_body: bytes | None = None,
        request_id: str | None = None,
        diagnosis: dict[str, str] | None = None,
        delivery_id: str | None = None,
        *,
        select_deliveries: Callable[[dict], list[dict]] | None = None,
    ) -> int:
        """Store an event. Pass ``raw_body`` (the bytes as received) so that bodies which
        are not valid UTF-8 can later be replayed and forwarded byte for byte.

        Accepted captures with a provider ID record the first retained match's original ID.
        The lookup and insert run in one SQLite write statement, including across processes.
        When provided, select_deliveries receives the stored, redacted event for an accepted
        original. Its rule definitions are queued in the same transaction.
        """
        body_base64 = None
        if raw_body is not None:
            try:
                raw_body.decode("utf-8")
            except UnicodeDecodeError:
                body_base64 = base64.b64encode(raw_body).decode()
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO events "
                "(source, received_at, headers, body, verification, reason, body_base64, request_id, "
                "diagnosis, delivery_id, duplicate_of) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                "(SELECT COALESCE(duplicate_of, id) FROM events "
                "WHERE source = ? AND delivery_id = ? AND verification = ? "
                "AND verification IN ('valid', 'no_secret') ORDER BY id LIMIT 1))",
                (
                    source,
                    _now(),
                    json.dumps(redact_headers(headers)),
                    body,
                    verification,
                    reason,
                    body_base64,
                    request_id,
                    json.dumps(diagnosis) if diagnosis else None,
                    delivery_id,
                    source,
                    delivery_id,
                    verification,
                ),
            )
            event_id = int(cur.lastrowid)
            if select_deliveries is not None and verification in ("valid", "no_secret"):
                row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
                if row["duplicate_of"] is None:
                    definitions = select_deliveries(_to_dict(row))
                    now = time.time()
                    conn.executemany(
                        "INSERT INTO deliveries (event_id, rule, next_attempt_at, rule_definition, "
                        "enqueued_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        [(event_id, rule["name"], int(now), json.dumps(rule), now) for rule in definitions],
                    )
            return event_id

    def check_writable(self, timeout: float = 1.0) -> None:
        """Raise ``sqlite3.Error`` unless a write transaction can be started right now.

        ``BEGIN IMMEDIATE`` takes the write lock without changing anything, so this proves the
        file can be opened, is not read-only and is not locked by a stuck writer, without adding
        rows to a database that a load balancer probes every few seconds. It waits at most
        ``timeout`` seconds, much less than the 5 seconds regular requests tolerate.
        """
        conn = sqlite3.connect(self.path, timeout=timeout, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("ROLLBACK")
        finally:
            conn.close()

    def get(self, event_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        return _to_dict(row) if row else None

    def list(
        self,
        limit: int = 50,
        source: str | None = None,
        q: str | None = None,
        since: str | None = None,
        until: str | None = None,
        verification: str | None = None,
        before_id: int | None = None,
        *,
        duplicates_only: bool = False,
    ) -> list[dict]:
        """Newest events first, optionally filtered.

        ``before_id`` keeps only events with a smaller id, so passing the id of the last event
        of a page returns the next page, and stays correct while new events arrive.

        ``q`` is a case-insensitive substring match on the body and headers. ``since`` and
        ``until`` are ISO dates or datetimes (UTC unless an offset is given); a date-only
        ``until`` includes that whole day. Raises ``ValueError`` for a malformed bound.
        """
        conditions: list[str] = []
        params: list = []
        if before_id is not None:
            conditions.append("id < ?")
            params.append(before_id)
        if source:
            conditions.append("source = ?")
            params.append(source)
        if verification:
            conditions.append("verification = ?")
            params.append(verification)
        if duplicates_only:
            conditions.append("duplicate_of IS NOT NULL")
        if q:
            pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            conditions.append("(body LIKE ? ESCAPE '\\' OR headers LIKE ? ESCAPE '\\')")
            params += [pattern, pattern]
        if since:
            conditions.append("received_at >= ?")
            params.append(time_bound(since))
        if until:
            conditions.append("received_at < ?")
            params.append(time_bound(until, end=True))
        query = "SELECT * FROM events"
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [_to_dict(r) for r in rows]

    def enqueue_resend(
        self, event_id: int, definition: dict, now: float
    ) -> int | Literal["event_not_found", "forward_not_found", "delivery_in_progress"]:
        """Queue exactly one additional attempt, serialized against claims and other resends."""
        rule = definition["name"]
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM events WHERE id = ?", (event_id,)).fetchone() is None:
                return "event_not_found"
            active = conn.execute(
                "SELECT 1 FROM deliveries WHERE event_id = ? AND rule = ? "
                "AND state IN ('pending', 'leased') LIMIT 1",
                (event_id, rule),
            ).fetchone()
            if active is not None:
                return "delivery_in_progress"
            previous = conn.execute(
                "SELECT attempt FROM forwards WHERE event_id = ? AND rule = ? ORDER BY id DESC LIMIT 1",
                (event_id, rule),
            ).fetchone()
            if previous is None:
                return "forward_not_found"
            attempt = previous["attempt"]
            # The worker uses absolute attempt numbers. Allow one more without resetting history.
            snapshot = {**definition, "retry": {**definition["retry"], "attempts": attempt + 1}}
            row = conn.execute(
                "INSERT INTO deliveries (event_id, rule, attempt, next_attempt_at, rule_definition, "
                "enqueued_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (event_id, rule, attempt, now, json.dumps(snapshot), now),
            )
            return int(row.lastrowid)

    def add_forward(
        self,
        event_id: int,
        rule: str,
        target_url: str,
        status_code: int | None,
        elapsed_ms: int,
        error: str = "",
        attempt: int = 1,
        *,
        delivery_state: str | None = None,
        delivery_claim: tuple[int, str] | None = None,
        delivery_next_attempt_at: float | None = None,
    ) -> int | None:
        with self._connect() as conn:
            if delivery_claim is not None:
                delivery_id, token = delivery_claim
                # Reject stale workers before either the job or its attempt history is changed.
                updated = conn.execute(
                    "UPDATE deliveries SET attempt = ?, state = ?, "
                    "next_attempt_at = COALESCE(?, next_attempt_at), "
                    "lease_token = CASE WHEN ? = 'leased' THEN lease_token END, "
                    "lease_expires_at = CASE WHEN ? = 'leased' THEN lease_expires_at END "
                    "WHERE id = ? AND state = 'leased' AND lease_token = ? "
                    f"AND lease_expires_at > {SQLITE_UNIX_TIME}",
                    (
                        attempt,
                        delivery_state,
                        delivery_next_attempt_at,
                        delivery_state,
                        delivery_state,
                        delivery_id,
                        token,
                    ),
                )
                if not updated.rowcount:
                    return None
            cur = conn.execute(
                "INSERT INTO forwards "
                "(event_id, rule, target_url, forwarded_at, status_code, elapsed_ms, error, attempt) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (event_id, rule, target_url, _now(), status_code, elapsed_ms, error, attempt),
            )
            if delivery_state is not None and delivery_claim is None:
                conn.execute(
                    "UPDATE deliveries SET attempt = ?, state = ? "
                    "WHERE event_id = ? AND rule = ? AND state = 'pending'",
                    (attempt, delivery_state, event_id, rule),
                )
            return int(cur.lastrowid)

    def claim_deliveries(
        self,
        token: str,
        now: float,
        lease_seconds: int,
        event_id: int | None = None,
        *,
        max_age_seconds: int | None = None,
    ) -> list[sqlite3.Row]:
        """Expire old available jobs, then lease a bounded batch for one event."""
        due = "((state = 'pending' AND next_attempt_at <= ?) OR (state = 'leased' AND lease_expires_at <= ?))"
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if max_age_seconds is not None:
                where = "" if event_id is None else " AND event_id = ?"
                # Bound the subtraction to representable Unix timestamps even for a large setting.
                cutoff = now - min(now, max_age_seconds)
                args = (cutoff, now) if event_id is None else (cutoff, now, event_id)
                conn.execute(
                    "UPDATE deliveries SET state = 'expired', expiry_reason = 'max_age_exceeded', "
                    "lease_token = NULL, lease_expires_at = NULL "
                    "WHERE enqueued_at <= ? AND state IN ('pending', 'leased') "
                    "AND (state = 'pending' OR lease_expires_at <= ?)" + where,
                    args,
                )
            if event_id is None:
                row = conn.execute(
                    f"SELECT event_id FROM deliveries WHERE {due} ORDER BY next_attempt_at, id LIMIT 1",
                    (now, now),
                ).fetchone()
                if row is None:
                    return []
                event_id = row["event_id"]
            rows = conn.execute(
                f"SELECT id, event_id, attempt, rule_definition, enqueued_at FROM deliveries "
                f"WHERE event_id = ? AND {due} ORDER BY id LIMIT ?",
                (event_id, now, now, DELIVERY_BATCH_SIZE),
            ).fetchall()
            conn.executemany(
                "UPDATE deliveries SET state = 'leased', lease_token = ?, lease_expires_at = ? "
                "WHERE id = ?",
                [(token, now + lease_seconds, row["id"]) for row in rows],
            )
        return rows

    def renew_deliveries(self, token: str, lease_seconds: int) -> bool:
        with self._connect() as conn:
            updated = conn.execute(
                f"UPDATE deliveries SET lease_expires_at = {SQLITE_UNIX_TIME} + ? "
                f"WHERE state = 'leased' AND lease_token = ? AND lease_expires_at > {SQLITE_UNIX_TIME}",
                (lease_seconds, token),
            )
            return bool(updated.rowcount)

    def release_deliveries(self, token: str) -> None:
        """Return this worker's unfinished claims to the queue without changing their schedule."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE deliveries SET state = 'pending', lease_token = NULL, lease_expires_at = NULL "
                "WHERE state = 'leased' AND lease_token = ? "
                f"AND lease_expires_at > {SQLITE_UNIX_TIME}",
                (token,),
            )

    def expire_delivery(
        self, delivery_id: int, token: str, reason: Literal["invalid_rule_snapshot", "max_age_exceeded"]
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE deliveries SET state = 'expired', expiry_reason = ?, "
                "lease_token = NULL, lease_expires_at = NULL "
                "WHERE id = ? AND state = 'leased' AND lease_token = ? "
                f"AND lease_expires_at > {SQLITE_UNIX_TIME}",
                (reason, delivery_id, token),
            )

    def purge(
        self,
        older_than: str | None = None,
        keep_last: int | None = None,
        *,
        protect_active_deliveries: bool = False,
    ) -> int:
        """Delete old events, their forward attempts and delivery rows. Return the event count.

        ``older_than`` (an ISO date/datetime, see ``time_bound``) removes events received
        before it; ``keep_last`` keeps only the newest N events. Both may be combined, and an
        event goes if either rule says so. With neither, nothing is deleted.
        Automatic retention protects events with pending or leased delivery jobs.
        """
        conditions: list[str] = []
        params: list = []
        if older_than:
            conditions.append("received_at < ?")
            params.append(time_bound(older_than))
        if keep_last is not None:
            if keep_last < 0:
                raise ValueError("keep_last must be >= 0")
            conditions.append("id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?)")
            params.append(keep_last)
        if not conditions:
            return 0
        where = "(" + " OR ".join(conditions) + ")"
        if protect_active_deliveries:
            where += (
                " AND NOT EXISTS (SELECT 1 FROM deliveries "
                "WHERE event_id = events.id AND state IN ('pending', 'leased'))"
            )
        with self._connect() as conn:
            doomed = f"SELECT id FROM events WHERE {where}"
            conn.execute(f"DELETE FROM forwards WHERE event_id IN ({doomed})", params)
            conn.execute(f"DELETE FROM deliveries WHERE event_id IN ({doomed})", params)
            return conn.execute(f"DELETE FROM events WHERE {where}", params).rowcount

    def count(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def queue_depth(self) -> int:
        """Count outstanding jobs, including delayed retries and leased jobs."""
        with self._connect() as conn:
            return conn.execute(
                "SELECT COUNT(*) FROM deliveries WHERE state IN ('pending', 'leased')"
            ).fetchone()[0]

    def delivery_counts(self) -> list[tuple[str, str, int]]:
        """Stored deliveries per (source, verification)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT source, verification, COUNT(*) FROM events GROUP BY source, verification"
            ).fetchall()
        return [(row[0], row[1], row[2]) for row in rows]

    def failure_counts(self) -> list[tuple[str, str, int]]:
        """Rejected deliveries (``invalid`` or ``unsigned``) per (source, diagnosed cause).

        Events stored before diagnoses existed, or whose diagnosis could not be read, count under
        ``undiagnosed``.
        """
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT source, diagnosis, COUNT(*) FROM events "
                "WHERE verification IN ('invalid', 'unsigned') GROUP BY source, diagnosis"
            ).fetchall()
        counts: dict[tuple[str, str], int] = {}
        for source, raw, count in rows:
            cause = (_load_diagnosis(raw) or {}).get("cause") or UNDIAGNOSED
            counts[(source, cause)] = counts.get((source, cause), 0) + count
        return [(source, cause, count) for (source, cause), count in counts.items()]

    def forward_counts(self) -> list[tuple[str, str, int]]:
        """Forward attempts per (rule, outcome), where outcome is "success" for a 2xx."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT rule, CASE WHEN status_code BETWEEN 200 AND 299 THEN 'success' "
                "ELSE 'failure' END AS outcome, COUNT(*) FROM forwards GROUP BY rule, outcome"
            ).fetchall()
        return [(row[0], row[1], row[2]) for row in rows]

    def list_forwards(self, event_id: int) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM forwards WHERE event_id = ? ORDER BY id", (event_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def latest_forwards(self) -> list[dict]:
        """The most recent attempt for each (event, rule) pair, newest first."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM forwards WHERE id IN "
                "(SELECT MAX(id) FROM forwards GROUP BY event_id, rule) ORDER BY id DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def dead_letter_candidates(self) -> list[dict]:
        """Return queue dead letters and legacy attempts that need classification."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT f.*, d.state AS delivery_state, d.attempt AS delivery_attempt
                FROM forwards AS f
                LEFT JOIN deliveries AS d ON d.id = (
                    SELECT id FROM deliveries WHERE event_id = f.event_id AND rule = f.rule
                    ORDER BY id DESC LIMIT 1
                )
                WHERE f.id IN (SELECT MAX(id) FROM forwards GROUP BY event_id, rule)
                  AND (
                    d.id IS NULL OR d.state = 'dead_letter'
                    OR (d.state = 'completed' AND f.attempt > d.attempt)
                  )
                ORDER BY f.id DESC
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def forwards_by_event(self, event_ids: list[int]) -> dict[int, list[dict]]:
        """Forward attempts for several events in one query, keyed by event id."""
        grouped: dict[int, list[dict]] = {event_id: [] for event_id in event_ids}
        if not event_ids:
            return grouped
        placeholders = ", ".join("?" * len(event_ids))
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM forwards WHERE event_id IN ({placeholders}) ORDER BY id", event_ids
            ).fetchall()
        for row in rows:
            grouped[row["event_id"]].append(dict(row))
        return grouped


UNDIAGNOSED = "undiagnosed"


def _migrate(conn: sqlite3.Connection) -> None:
    """Bring databases created by older versions up to the current schema."""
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


# Headers that carry the sender's credentials for *some* service. HookScope authenticates
# providers by signature, never by these, so keeping them only creates a place for a token
# to leak: into the dashboard, backups, and replays sent to other hosts.
SENSITIVE_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie"})
REDACTED = "[redacted]"


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """A copy of ``headers`` with credential values replaced by ``[redacted]``."""
    return {k: REDACTED if k.lower() in SENSITIVE_HEADERS else v for k, v in headers.items()}


def body_bytes(event: dict) -> bytes:
    """The event body exactly as received (falls back to the UTF-8 text)."""
    encoded = event.get("body_base64")
    if encoded:
        try:
            return base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            pass
    return event["body"].encode()


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def time_bound(value: str, end: bool = False) -> str:
    """Normalise an ISO date/datetime to the UTC format used for ``received_at``.

    With ``end=True`` the result is an exclusive upper bound: a date-only value moves to
    the start of the next day so the whole day is included.
    """
    value = value.strip()
    if len(value) == 10:
        day = date.fromisoformat(value)
        if end:
            day += timedelta(days=1)
        moment = datetime(day.year, day.month, day.day, tzinfo=UTC)
    else:
        moment = datetime.fromisoformat(value)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        if end:
            # received_at has second precision, so "until 10:00:00" should include 10:00:00.
            moment += timedelta(seconds=1)
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _to_dict(row: sqlite3.Row) -> dict:
    event = dict(row)
    event["headers"] = json.loads(event["headers"])
    event["diagnosis"] = _load_diagnosis(event.get("diagnosis"))
    return event


def _load_diagnosis(raw: str | None) -> dict[str, str] | None:
    """The stored diagnosis, or None when there is none or it cannot be read."""
    if not raw:
        return None
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _record_rule_change(conn, name: str, actor: str, before, after: dict | None) -> None:
    """Store the snapshot in the same write transaction as its definition."""
    if actor not in {"programmatic", "anonymous", "admin_basic", "admin_bearer"}:
        raise ValueError("unknown rule-change actor")
    previous = json.loads(before["definition"]) if before else None
    if previous == after:
        return
    conn.execute(
        "INSERT INTO rule_changes (name, changed_at, actor, before_definition, after_definition) "
        "VALUES (?, ?, ?, ?, ?)",
        (name, _now(), actor, json.dumps(previous) if previous is not None else None,
         json.dumps(after) if after is not None else None),
    )


def _validated_rule(definition: dict):
    from .rules import InvalidRuleError, parse_rules

    if not isinstance(definition, dict) or not isinstance(definition.get("name"), str):
        raise InvalidRuleError("stored rules require an explicit name")
    if not definition["name"].strip():
        raise InvalidRuleError("stored rules require a nonempty name")
    return parse_rules([definition])[0]
