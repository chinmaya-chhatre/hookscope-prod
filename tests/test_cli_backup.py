"""Exercise SQLite backup through the HookScope CLI."""

import sqlite3
from contextlib import closing

import pytest

from hookscope.cli import main
from hookscope.store import EventStore


def test_backup_includes_committed_wal_data(tmp_path, capsys):
    source = tmp_path / "capture #1.db"
    destination = tmp_path / "backup.db"
    EventStore(str(source))
    with closing(sqlite3.connect(source)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute(
            "INSERT INTO events (source, received_at, headers, body, verification, reason) "
            "VALUES ('github', '2026-01-01', '{}', 'saved payload', 'valid', '')"
        )
        writer.commit()
        assert source.with_name(source.name + "-wal").stat().st_size > 0
        writer.execute("UPDATE events SET body = 'uncommitted'")

        assert main(["backup", "--from-sqlite", str(source), "--to", str(destination)]) == 0
        assert str(destination) in capsys.readouterr().out
        with closing(sqlite3.connect(destination.as_uri() + "?mode=ro", uri=True)) as snapshot:
            assert snapshot.execute("SELECT body FROM events").fetchall() == [("saved payload",)]
            assert snapshot.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    assert not destination.with_name(destination.name + "-wal").exists()


@pytest.mark.parametrize("source_kind", ["missing", "invalid", "unrelated"])
def test_bad_source_leaves_no_snapshot(tmp_path, capsys, source_kind):
    source = tmp_path / "source.db"
    destination = tmp_path / "backup.db"
    if source_kind == "invalid":
        source.write_bytes(b"not SQLite")
    elif source_kind == "unrelated":
        with closing(sqlite3.connect(source)) as conn:
            conn.execute("CREATE TABLE unrelated (id INTEGER)")
    before = set(tmp_path.iterdir())

    assert main(["backup", "--from-sqlite", str(source), "--to", str(destination)]) == 2
    assert "backup failed" in capsys.readouterr().err
    assert set(tmp_path.iterdir()) == before


@pytest.mark.parametrize("destination_kind", ["existing", "source", "dangling"])
def test_backup_does_not_replace_destination(tmp_path, capsys, destination_kind):
    source = tmp_path / "source.db"
    EventStore(str(source))
    original = source.read_bytes()
    destination = tmp_path / "backup.db"
    if destination_kind == "existing":
        destination.write_bytes(b"preserve this")
    elif destination_kind == "source":
        destination = source
    else:
        destination.symlink_to(tmp_path / "missing")

    assert main(["backup", "--from-sqlite", str(source), "--to", str(destination)]) == 2
    assert "destination already exists" in capsys.readouterr().err
    assert source.read_bytes() == original
    if destination_kind == "existing":
        assert destination.read_bytes() == b"preserve this"
    elif destination_kind == "dangling":
        assert destination.is_symlink()
        assert not destination.exists()
