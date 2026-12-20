"""PostgreSQL bootstrap checks run with a dedicated CI database."""

import os
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest

import hookscope.postgres as postgres


@pytest.fixture
def dsn():
    return os.environ["HOOKSCOPE_TEST_POSTGRES_URL"]


def test_concurrent_bootstrap_and_reopen(dsn):
    def versions():
        with postgres.postgres_pool(dsn) as pool, pool.connection() as conn:
            return conn.execute("SELECT version FROM hookscope.schema_version").fetchall()

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert list(workers.map(lambda _: versions(), range(2))) == [[(1,), (2,), (3,)], [(1,), (2,), (3,)]]

    with postgres.postgres_pool(dsn) as pool, pool.connection() as conn:
        tables = conn.execute(
            "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'hookscope'"
        ).fetchall()
        assert {name for (name,) in tables} == {
            "schema_version",
            "events",
            "rules",
            "rule_changes",
            "deliveries",
            "forwards",
        }
        indexes = conn.execute(
            "SELECT indexname FROM pg_catalog.pg_indexes WHERE schemaname = 'hookscope'"
        ).fetchall()
        assert {
            "events_received_at",
            "events_source_id",
            "events_delivery_lookup",
            "forwards_event_rule",
            "deliveries_event_rule",
            "deliveries_pending_due",
            "deliveries_leased_due",
        }.issubset({name for (name,) in indexes})
        with pytest.raises(psycopg.errors.ForeignKeyViolation), conn.transaction():
            conn.execute(
                "INSERT INTO hookscope.deliveries (event_id, rule, next_attempt_at, enqueued_at) "
                "VALUES (-1, 'example', 0, 0)"
            )
        assert conn.execute("SELECT version FROM hookscope.schema_version").fetchall() == [(1,), (2,), (3,)]


def test_failed_upgrade_rolls_back_and_closes_pool(dsn, monkeypatch):
    with postgres.postgres_pool(dsn):
        pass

    with monkeypatch.context() as patch:
        patch.setattr(
            postgres,
            "_MIGRATIONS",
            (*postgres._MIGRATIONS, ("CREATE TABLE hookscope.rollback_probe (id integer)", "SELECT 1 / 0")),
        )
        with pytest.raises(psycopg.errors.DivisionByZero), postgres.postgres_pool(dsn):
            pytest.fail("Pool opened with a failed schema migration")

    with postgres.postgres_pool(dsn) as pool, pool.connection() as conn:
        assert conn.execute("SELECT to_regclass('hookscope.rollback_probe')").fetchone() == (None,)
        assert conn.execute("SELECT version FROM hookscope.schema_version").fetchall() == [(1,), (2,), (3,)]


def test_refuses_schema_from_newer_release(dsn):
    with postgres.postgres_pool(dsn) as pool, pool.connection() as conn:
        conn.execute("INSERT INTO hookscope.schema_version VALUES (4)")
    try:
        with pytest.raises(RuntimeError, match="schema is newer"), postgres.postgres_pool(dsn):
            pytest.fail("Pool opened with a newer schema")
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM hookscope.schema_version WHERE version = 4")
