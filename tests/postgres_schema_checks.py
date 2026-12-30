"""PostgreSQL bootstrap checks run with a dedicated CI database."""

import json
import os
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from fastapi.testclient import TestClient

import hookscope.postgres as postgres
from hookscope.main import create_app
from hookscope.rules import ForwardRule

VERSIONS = [(1,), (2,), (3,), (4,), (5,), (6,)]


@pytest.fixture
def dsn():
    return os.environ["HOOKSCOPE_TEST_POSTGRES_URL"]


def test_concurrent_bootstrap_and_reopen(dsn):
    def versions():
        with postgres.postgres_pool(dsn) as pool, pool.connection() as conn:
            return conn.execute("SELECT version FROM hookscope.schema_version").fetchall()

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert list(workers.map(lambda _: versions(), range(2))) == [VERSIONS, VERSIONS]

    with postgres.postgres_pool(dsn) as pool, pool.connection() as conn:
        tables = conn.execute(
            "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'hookscope'"
        ).fetchall()
        assert {name for (name,) in tables} == {
            "schema_version",
            "api_tokens",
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
        assert conn.execute("SELECT version FROM hookscope.schema_version").fetchall() == VERSIONS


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
        assert conn.execute("SELECT version FROM hookscope.schema_version").fetchall() == VERSIONS


def test_refuses_schema_from_newer_release(dsn):
    newer = VERSIONS[-1][0] + 1
    with postgres.postgres_pool(dsn) as pool, pool.connection() as conn:
        conn.execute("INSERT INTO hookscope.schema_version VALUES (%s)", (newer,))
    try:
        with pytest.raises(RuntimeError, match="schema is newer"), postgres.postgres_pool(dsn):
            pytest.fail("Pool opened with a newer schema")
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM hookscope.schema_version WHERE version = %s", (newer,))


def test_application_selects_postgres_and_reloads_persisted_data(dsn, monkeypatch, tmp_path):
    sqlite_path = tmp_path / "unused.db"
    monkeypatch.setenv("HOOKSCOPE_DATABASE_URL", dsn)
    monkeypatch.setenv("HOOKSCOPE_DB", str(sqlite_path))
    monkeypatch.delenv("HOOKSCOPE_ADMIN_PASSWORD", raising=False)
    definition = ForwardRule("startup-test", "https://example.test/hooks", enabled=False).to_dict()

    app = create_app(secrets={})
    with TestClient(app) as client:
        assert client.get("/readyz").status_code == 200
        created = client.post("/api/rules", json=definition)
        assert created.status_code == 201, created.text
        response = client.post("/hooks/generic", json={"message": "persisted"})
        assert response.status_code == 202
        event_id = response.json()["id"]

    with TestClient(app) as client:
        assert json.loads(client.get(f"/api/events/{event_id}").json()["body"]) == {"message": "persisted"}
        assert any(rule["name"] == "startup-test" for rule in client.get("/api/rules").json())
        updated = {**definition, "target_url": "https://example.test/other"}
        assert client.put("/api/rules/startup-test", json=updated).status_code == 200
        assert client.delete("/api/rules/startup-test").status_code == 200

    with postgres.postgres_pool(dsn) as pool:
        storage = postgres.PostgresStore(pool)
        rows = storage.rule_history(name="startup-test")
        assert [(row["before"], row["after"]) for row in rows] == [
            (updated, None), (definition, updated), (None, definition)
        ]
    assert not sqlite_path.exists()


def test_startup_rejects_read_only_database(dsn, monkeypatch):
    separator = "&" if "?" in dsn else "?"
    monkeypatch.setenv(
        "HOOKSCOPE_DATABASE_URL", dsn + separator + "options=-c%20default_transaction_read_only%3Don"
    )
    with pytest.raises(RuntimeError, match="PostgreSQL startup failed"), TestClient(create_app(rules=[])):
        pytest.fail("The application started on a read-only database")
