import json

from hookscope.cli import main
from hookscope.store import EventStore


def test_token_lifecycle_in_configured_sqlite(tmp_path, monkeypatch, capsys):
    database = tmp_path / "tokens.db"
    monkeypatch.setenv("HOOKSCOPE_DB", str(database))
    monkeypatch.delenv("HOOKSCOPE_DATABASE_URL", raising=False)

    assert main(["token", "create", "--scope", "replay"]) == 0
    created = json.loads(capsys.readouterr().out)
    token_id, credential = created["token_id"], created["token"]
    assert created["scope"] == "replay"
    store = EventStore(str(database))
    active = store.active_api_token(credential)
    assert (active.token_id, active.scope) == (token_id, "replay")

    assert main(["token", "list"]) == 0
    assert json.loads(capsys.readouterr().out) == [
        {"token_id": token_id, "scope": "replay", "revoked": False}
    ]

    assert main(["token", "revoke", token_id]) == 0
    assert credential not in capsys.readouterr().out
    assert store.active_api_token(credential) is None
    assert main(["token", "list"]) == 0
    assert json.loads(capsys.readouterr().out) == [
        {"token_id": token_id, "scope": "replay", "revoked": True}
    ]
    assert main(["token", "revoke", token_id]) == 1
    assert "already revoked" in capsys.readouterr().err


def test_explicit_db_and_default_scope(tmp_path, monkeypatch, capsys):
    database = tmp_path / "explicit.db"
    unselected = tmp_path / "unselected.db"
    monkeypatch.setenv("HOOKSCOPE_DB", str(unselected))
    monkeypatch.delenv("HOOKSCOPE_DATABASE_URL", raising=False)

    assert main(["token", "--db", str(database), "create"]) == 0
    assert json.loads(capsys.readouterr().out)["scope"] == "read"
    assert database.is_file()
    assert not unselected.exists()


def test_conflicting_database_configuration_keeps_credentials_private(tmp_path, monkeypatch, capsys):
    database = tmp_path / "tokens.db"
    monkeypatch.setenv("HOOKSCOPE_DATABASE_URL", "postgresql://user:synthetic-password@example.test/db")

    assert main(["token", "--db", str(database), "list"]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "synthetic-password" not in output.err
    assert not database.exists()
