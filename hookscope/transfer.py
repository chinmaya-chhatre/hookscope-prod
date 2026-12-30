"""Copy a stopped HookScope SQLite database to an empty PostgreSQL store."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .migrations import MIGRATIONS
from .postgres import PostgresDependencyError, postgres_pool

# Parent tables precede dependent rows. These identifiers are internal constants.
_TABLES = {
    "events": (
        "id",
        "source",
        "received_at",
        "headers",
        "body",
        "verification",
        "reason",
        "body_base64",
        "request_id",
        "diagnosis",
        "delivery_id",
        "duplicate_of",
    ),
    "rules": ("name", "definition"),
    "rule_changes": ("id", "name", "changed_at", "actor", "before_definition", "after_definition"),
    "deliveries": (
        "id",
        "event_id",
        "rule",
        "attempt",
        "state",
        "next_attempt_at",
        "rule_definition",
        "enqueued_at",
        "expiry_reason",
        "lease_token",
        "lease_expires_at",
    ),
    "forwards": (
        "id",
        "event_id",
        "rule",
        "target_url",
        "forwarded_at",
        "status_code",
        "elapsed_ms",
        "error",
        "attempt",
    ),
}
_API_TOKEN_COLUMNS = ("token_id", "token_digest", "created_at", "revoked_at")
_TIMESTAMPS = {"received_at", "changed_at", "forwarded_at", "created_at", "revoked_at"}
_JSONB = {"headers", "diagnosis"}
_JSON = {"definition", "before_definition", "after_definition", "rule_definition"}


class TransferError(RuntimeError):
    """A migration failure safe to show without connection details or stored data."""


def _convert(column: str, value: Any) -> object:
    from psycopg.types.json import Json, Jsonb

    if value is None:
        return None
    if column in _JSONB:
        return Jsonb(json.loads(value))
    if column in _JSON:
        # Preserve ordered transform mappings via the target's JSON columns.
        return Json(json.loads(value))
    if column in _TIMESTAMPS:
        timestamp = datetime.fromisoformat(value)
        return timestamp if timestamp.tzinfo is not None else timestamp.replace(tzinfo=UTC)
    if column == "body" and isinstance(value, str):
        # PostgreSQL stores the UTF-8 display body and separate exact-body base64, like SQLite.
        return value.encode()
    return value


def _next_id(source: sqlite3.Connection, table: str) -> int:
    highest = source.execute(f"SELECT COALESCE(MAX(id), 0) FROM {table}").fetchone()[0]
    sequence = source.execute("SELECT seq FROM sqlite_sequence WHERE name = ?", (table,)).fetchone()
    return max(0, highest, sequence[0] if sequence else 0) + 1


def migrate_sqlite(path: Path, database_url: str) -> dict[str, int]:
    """Read one SQLite snapshot and commit all PostgreSQL data and identity changes together."""
    try:
        from psycopg import Error, sql
        from psycopg_pool import PoolTimeout
    except ImportError:
        raise PostgresDependencyError("PostgreSQL support requires installing hookscope[postgres]") from None

    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as source:
            source.execute("BEGIN")
            version_table = source.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'"
            ).fetchone()
            version = (
                source.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
                if version_table
                else None
            )
            if version not in range(1, len(MIGRATIONS) + 1):
                raise TransferError("Source must use a supported HookScope SQLite schema")
            source_tables = _TABLES.copy()
            if version >= 2:
                token_columns = (*_API_TOKEN_COLUMNS, "scope") if version >= 3 else _API_TOKEN_COLUMNS
                source_tables["api_tokens"] = token_columns
            with postgres_pool(database_url) as pool, pool.connection() as destination:
                destination.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                destination.execute("SET LOCAL lock_timeout = '5s'")
                destination_tables = (*_TABLES, "api_tokens")
                tables = ", ".join(f"hookscope.{table}" for table in destination_tables)
                destination.execute(f"LOCK TABLE {tables} IN SHARE ROW EXCLUSIVE MODE")
                if any(
                    destination.execute(f"SELECT 1 FROM hookscope.{table} LIMIT 1").fetchone()
                    for table in destination_tables
                ):
                    raise TransferError("Destination HookScope tables must be empty")

                counts = {}
                for table, columns in source_tables.items():
                    fields = ", ".join(columns)
                    count = 0
                    with destination.cursor().copy(f"COPY hookscope.{table} ({fields}) FROM STDIN") as copy:
                        for row in source.execute(f"SELECT {fields} FROM {table}"):
                            copy.write_row(
                                tuple(
                                    _convert(column, value)
                                    for column, value in zip(columns, row, strict=True)
                                )
                            )
                            count += 1
                    counts[table] = count
                    if "id" in columns:
                        # RESTART is transactional, unlike setval(). Preserve purged SQLite IDs too.
                        destination.execute(
                            sql.SQL("ALTER TABLE hookscope.{} ALTER COLUMN id RESTART WITH {}").format(
                                sql.Identifier(table), sql.Literal(_next_id(source, table))
                            )
                        )
            return counts
    except sqlite3.Error:
        raise TransferError("Cannot read the SQLite source. Check the file and its schema.") from None
    except (Error, PoolTimeout, RuntimeError) as exc:
        if isinstance(exc, (TransferError, PostgresDependencyError)):
            raise
        raise TransferError(
            "PostgreSQL migration failed. Check connectivity, schema, permissions and source data."
        ) from None
    except (ValueError, TypeError, OverflowError):
        raise TransferError("Source or destination configuration contains unsupported values") from None
