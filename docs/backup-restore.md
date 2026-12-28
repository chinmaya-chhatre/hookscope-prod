# Back up and restore HookScope

## SQLite

Use the database file configured by `HOOKSCOPE_DB` or the server's `--db` option.
The default is `hookscope.db`. Run the backup where that database and any SQLite
WAL and shared-memory files are accessible.

```sh
hookscope backup --from-sqlite hookscope.db --to backups/hookscope-2026-12-25.db
```

Create the destination directory first. Use a filesystem that supports hard links.
The command uses SQLite's online backup API to include committed data in the WAL
and produce a consistent snapshot while HookScope is running. It checks the copy
before publishing a standalone file and refuses to overwrite an existing path.
Use distinct filenames for successive backups. If continuous writes prevent the
copy from finishing, pause ingestion and retry.

The snapshot contains captured payloads, stored forwarding rules, delivery history,
queued work, and API token digests and revocation records. Limit access and keep a copy
outside the server's storage. Save configuration, environment secrets, and file-based
rules separately.

To restore:

1. Stop every HookScope process using the destination database, including workers.
2. Check the backup with `sqlite3 backups/hookscope-2026-12-25.db 'PRAGMA integrity_check;'`.
   The expected result is `ok`.
3. Preserve the old database together with any matching `-wal`, `-shm`, or `-journal`
   files by moving them to a separate directory. Copy the backup to the configured
   database path and give the HookScope service account read and write access.
4. Restore the matching configuration and start the same HookScope version used
   for the backup. Verify captures and rules. Restored pending deliveries may be
   sent again when workers start, so account for duplicate delivery before resuming
   forwarding.

## PostgreSQL

For a PostgreSQL deployment, use PostgreSQL's tools. Set the standard `PG*` connection
settings for the source before taking a custom-format dump.

```sh
pg_dump --format=custom --file=hookscope.dump
```

Restore into a fresh database while HookScope is stopped. Set the connection
settings for that destination and run:

```sh
pg_restore --exit-on-error --single-transaction --dbname=hookscope_restore hookscope.dump
```

Point `HOOKSCOPE_DATABASE_URL` at the restored database after checking its ownership
and service account permissions. Apply the same configuration and queued delivery
checks as for SQLite. Back up database roles separately if recovery depends on them.

## API token records

Both database backends store only the digest of each generated API token. The
storage interface returns the plaintext credential once when creating a token.
Keep that credential in a secret store and use its separate ID to revoke it.

Restoring a snapshot taken before a revocation restores the token's active record.
Reapply revocations made after the backup. SQLite-to-PostgreSQL migration preserves
token digests and revocation records when the source contains them.
