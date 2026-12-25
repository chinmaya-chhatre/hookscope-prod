"""CLI input checks that do not require a PostgreSQL service."""

from hookscope.cli import main


def test_migration_requires_postgres_url(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("HOOKSCOPE_DATABASE_URL", raising=False)
    assert main(["migrate", "--from-sqlite", str(tmp_path / "missing.db")]) == 2
    assert "Set HOOKSCOPE_DATABASE_URL" in capsys.readouterr().err
    assert not (tmp_path / "missing.db").exists()


def test_migration_redacts_invalid_destination(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("HOOKSCOPE_DATABASE_URL", "https://user:private-password@example.test")
    assert main(["migrate", "--from-sqlite", str(tmp_path / "missing.db")]) == 2
    message = capsys.readouterr().err
    assert "must be a PostgreSQL URL" in message
    assert "private-password" not in message
