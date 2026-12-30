"""Verify the SQLite migration against a dedicated PostgreSQL database."""

import json
import os
import sqlite3
from contextlib import closing
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from hookscope.cli import main
from hookscope.postgres import PostgresStore, postgres_pool
from hookscope.store import EventStore, body_bytes


@pytest.fixture
def destination(monkeypatch):
    admin_url = os.environ["HOOKSCOPE_TEST_POSTGRES_URL"]
    name = f"transfer_{uuid4().hex}"
    with psycopg.connect(admin_url, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        url = make_conninfo(admin_url, dbname=name)
        # Keep the CLI on its normal URL-based configuration path.
        parts = urlsplit(admin_url)
        monkeypatch.setenv("HOOKSCOPE_DATABASE_URL", urlunsplit(parts._replace(path=f"/{name}")))
        try:
            yield url
        finally:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "source with spaces.db"
    EventStore(str(path))
    stamp = "2026-01-02T03:04:05+00:00"
    definition = '{"name":"demo","transform":{"z":"first","a":"second"}}'
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executemany(
            "INSERT INTO events "
            "(id,source,received_at,headers,body,verification,body_base64,delivery_id,duplicate_of) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            [
                (7, "generic", stamp, '{"x-test":"yes"}', "\ufffd\x00", "valid", "/wA=", "event-1", None),
                (9, "generic", stamp, "{}", "duplicate", "valid", None, "event-1", 7),
                (60, "generic", stamp, "{}", "purged", "valid", None, None, None),
            ],
        )
        conn.execute("DELETE FROM events WHERE id = 60")
        conn.execute("INSERT INTO rules VALUES ('demo', ?)", (definition,))
        conn.execute(
            "INSERT INTO rule_changes (id,name,changed_at,actor,after_definition) VALUES (3,'demo',?,?,?)",
            (stamp, "programmatic", definition),
        )
        conn.execute(
            "INSERT INTO deliveries "
            "(id,event_id,rule,attempt,state,next_attempt_at,enqueued_at,rule_definition,"
            "lease_token,lease_expires_at) VALUES (4,7,'demo',2,'leased',12,10,?,'lease',1000)",
            (definition,),
        )
        conn.execute(
            "INSERT INTO forwards (id,event_id,rule,target_url,forwarded_at,status_code,elapsed_ms,attempt) "
            "VALUES (5,7,'demo','https://example.test',?,503,12,2)",
            (stamp,),
        )
    return path


def test_migrate_preserves_records_and_identity_high_water(source, destination, capsys):
    sqlite_store = EventStore(str(source))
    active_id, active = sqlite_store.create_api_token(scope="replay")
    revoked_id, revoked = sqlite_store.create_api_token()
    assert sqlite_store.revoke_api_token(revoked_id)
    original = source.read_bytes()
    assert main(["migrate", "--from-sqlite", str(source)]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "events": 2,
        "rules": 1,
        "rule_changes": 1,
        "deliveries": 1,
        "forwards": 1,
        "api_tokens": 2,
    }
    assert source.read_bytes() == original
    with postgres_pool(destination) as pool:
        store = PostgresStore(pool)
        assert store.active_api_token_id(active) == active_id
        assert store.active_api_token(active).scope == "replay"
        assert store.active_api_token_id(revoked) is None
        assert store.revoke_api_token(revoked_id) is False
        record = store.get(7)
        assert body_bytes(record) == b"\xff\x00"
        assert record["headers"] == {"x-test": "yes"}
        assert record["received_at"] == "2026-01-02T03:04:05+00:00"
        assert store.get(9)["duplicate_of"] == 7
        assert store.list_forwards(7)[0]["id"] == 5
        with pool.connection() as conn:
            assert conn.execute(
                "SELECT attempt, state, lease_token, lease_expires_at FROM hookscope.deliveries"
            ).fetchone() == (2, "leased", "lease", 1000)
            rule = conn.execute(
                "SELECT after_definition FROM hookscope.rule_changes WHERE id = 3"
            ).fetchone()[0]
            assert list(rule["transform"]) == ["z", "a"]
            assert conn.execute(
                "INSERT INTO hookscope.events (source,received_at,headers,body,verification) "
                "VALUES ('generic',now(),'{}',decode('','hex'),'valid') RETURNING id"
            ).fetchone() == (61,)
    assert main(["migrate", "--from-sqlite", str(source)]) == 2
    assert "must be empty" in capsys.readouterr().err


def test_migrate_rolls_back_after_later_table_fails(source, destination, capsys):
    with closing(sqlite3.connect(source)) as conn, conn:
        conn.execute("UPDATE forwards SET elapsed_ms = 'bad-stored-value'")
    assert main(["migrate", "--from-sqlite", str(source)]) == 2
    assert "bad-stored-value" not in capsys.readouterr().err
    with postgres_pool(destination) as pool, pool.connection() as conn:
        for table in ("events", "rules", "rule_changes", "deliveries", "forwards"):
            assert conn.execute(
                sql.SQL("SELECT count(*) FROM hookscope.{}").format(sql.Identifier(table))
            ).fetchone() == (0,)
        assert conn.execute(
            "INSERT INTO hookscope.events (source,received_at,headers,body,verification) "
            "VALUES ('generic',now(),'{}',decode('','hex'),'valid') RETURNING id"
        ).fetchone() == (1,)


def test_migrate_accepts_sqlite_version_one_without_tokens(source, destination, capsys):
    with closing(sqlite3.connect(source)) as conn, conn:
        conn.execute("DROP TABLE api_tokens")
        conn.execute("DELETE FROM schema_version WHERE version > 1")

    assert main(["migrate", "--from-sqlite", str(source)]) == 0
    assert json.loads(capsys.readouterr().out)["events"] == 2
    with postgres_pool(destination) as pool, pool.connection() as conn:
        assert conn.execute("SELECT count(*) FROM hookscope.api_tokens").fetchone() == (0,)


def test_migrate_accepts_sqlite_version_two_and_defaults_to_read(source, destination, capsys):
    token_id, token = EventStore(str(source)).create_api_token()
    with closing(sqlite3.connect(source)) as conn, conn:
        conn.execute("ALTER TABLE api_tokens DROP COLUMN scope")
        conn.execute("DELETE FROM schema_version WHERE version > 2")

    assert main(["migrate", "--from-sqlite", str(source)]) == 0
    assert json.loads(capsys.readouterr().out)["api_tokens"] == 1
    with postgres_pool(destination) as pool:
        active = PostgresStore(pool).active_api_token(token)
        assert (active.token_id, active.scope) == (token_id, "read")
