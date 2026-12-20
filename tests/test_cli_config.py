import json

from hookscope.cli import main


def test_config_shows_effective_settings_and_masks_secrets(monkeypatch, capsys):
    monkeypatch.setenv("HOOKSCOPE_DB", "custom.db")
    monkeypatch.setenv("HOOKSCOPE_SECRET_GITHUB", "provider-secret-value")
    monkeypatch.setenv("HOOKSCOPE_ADMIN_PASSWORD", "admin-password-value")

    assert main(["config"]) == 0

    output = capsys.readouterr().out
    config = json.loads(output)
    assert config["db_path"] == "custom.db"
    assert config["secrets"]["github"] == "********"
    assert config["admin_password"] == "********"
    assert "provider-secret-value" not in output
    assert "admin-password-value" not in output


def test_config_reports_invalid_settings(monkeypatch, capsys):
    monkeypatch.setenv("HOOKSCOPE_MAX_BODY_BYTES", "invalid")

    assert main(["config"]) == 2
    assert "HOOKSCOPE_MAX_BODY_BYTES" in capsys.readouterr().err


def test_postgres_url_is_masked_in_cli_output(monkeypatch, capsys):
    url = "postgresql://user:database-secret@localhost/hookscope"
    monkeypatch.setenv("HOOKSCOPE_DATABASE_URL", url)

    assert main(["config"]) == 0
    result = capsys.readouterr()
    assert json.loads(result.out)["database_url"] == "********"
    assert url not in result.out and "database-secret" not in result.out

    assert main(["serve", "--check"]) == 0
    result = capsys.readouterr()
    assert "database: PostgreSQL" in result.out
    assert url not in result.out and "database-secret" not in result.out


def test_bad_postgres_url_is_rejected_without_echoing_secret(monkeypatch, capsys):
    monkeypatch.setenv("HOOKSCOPE_DATABASE_URL", "mysql://user:database-secret@localhost/hookscope")

    assert main(["config"]) == 2
    result = capsys.readouterr()
    assert "HOOKSCOPE_DATABASE_URL" in result.err
    assert "database-secret" not in result.err
