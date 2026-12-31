# Manage API tokens

Run these commands with access to the database used by the HookScope server.
They connect directly to storage. Set `HOOKSCOPE_DATABASE_URL` for PostgreSQL
or `HOOKSCOPE_DB` for SQLite. SQLite defaults to `hookscope.db` in the working
directory. To select an explicit SQLite path, put `--db` before the subcommand.

```sh
hookscope token --db /path/to/hookscope.db create --scope replay
hookscope token --db /path/to/hookscope.db list
hookscope token --db /path/to/hookscope.db revoke TOKEN_ID
```

With PostgreSQL configured, use the same subcommands without `--db`. Keep the
connection URL in the environment and use the same database as the server.

`create` prints a JSON object with `token_id`, `scope` and `token`. Store the
credential securely from that first output. Keep it out of terminal recordings
and CI logs. Use it as `Authorization: Bearer <token>`. The default scope is
`read`. Choose `replay` for replay or resend, or `admin` for administrative API
operations. See the [authentication overview](../README.md) for scope details.

`list` prints a JSON array containing `token_id`, `scope` and `revoked` for
each record. It exposes no credential or digest. Pass the ID from that output
to `revoke`. After revocation, new API requests with that token receive HTTP
401. Revoking an unknown or already revoked ID exits with status 1. A database
or configuration error exits with status 2.
