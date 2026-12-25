"""Create standalone SQLite snapshots without stopping HookScope."""

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory


def backup_sqlite(source: Path, destination: Path) -> None:
    """Copy a HookScope SQLite database, then publish it without replacing a file."""
    if os.path.lexists(destination):
        raise FileExistsError(f"destination already exists: {destination}")
    if not source.is_file():
        raise ValueError(f"source is not a database file: {source}")

    with TemporaryDirectory(prefix=".hookscope-backup-", dir=destination.parent) as scratch:
        snapshot = Path(scratch) / "snapshot.db"
        snapshot.touch(mode=0o600)
        uri = source.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as origin, closing(sqlite3.connect(snapshot)) as copy:
            tables = origin.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' "
                "AND name IN ('schema_version', 'events')"
            ).fetchone()[0]
            if tables != 2:
                raise ValueError("source is not a HookScope SQLite database")
            origin.backup(copy, pages=256)
            if copy.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                raise ValueError("could not make the backup a standalone SQLite file")
            if copy.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise ValueError("backup failed the SQLite integrity check")

        os.link(snapshot, destination)
