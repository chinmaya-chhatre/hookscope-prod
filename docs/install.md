# Install the command line tool

Use Python 3.11 or later. Run `pip install .` from a source checkout, then `hookscope --help` or `hookscope --version`. To build a distributable wheel, install `build` and run `python -m build --wheel`. Install the resulting file with `pip install dist/*.whl`.

CI builds and installs the wheel in a separate virtual environment, checks the console command outside the checkout and verifies bundled dashboard templates. This does not publish the package to PyPI.

## SQLite database upgrades

HookScope upgrades its SQLite database on startup and records the applied
versions in the `schema_version` table. The first version also adopts
databases created by older HookScope releases and preserves their existing
events, forwarding history, rules and delivery queue. Each startup applies
pending upgrades in a single transaction. If an upgrade fails, the schema,
data and recorded versions roll back together. An older HookScope release
with version checking stops at startup when it encounters a newer schema.

When embedding HookScope, `create_app(store=...)` accepts a backend that
implements `hookscope.storage.Storage`. The bundled backend is SQLite
(`hookscope.store.EventStore`). The interface describes the records used by
capture, retention and delivery, including claimed jobs as plain dictionaries.

### Test a storage backend

Run `python -m pytest tests/test_storage_contract.py` from a source checkout
with pytest installed. The suite exercises the public `Storage` methods for
capture, rule history, delivery leases, forwarding and retention. To run
the same cases against another backend, add a named factory to the
parametrized `storage` fixture. Provide isolated, empty storage for each
case and register cleanup for any resources the factory opens.

## PostgreSQL schema and connection pool

Install the optional dependencies with `pip install '.[postgres]'`. Code
embedding HookScope can use `hookscope.postgres.postgres_pool(conninfo)` as a
context manager to initialize the `hookscope` schema and borrow connections.
Use a PostgreSQL database role that can create that schema on first use and
apply its migrations. Pass the connection string through your application's
secret configuration.

Schema upgrades run in a single transaction and concurrent starts share a
database lock. Opening the pool fails if the database schema is from a newer
release. The app selects PostgreSQL when `HOOKSCOPE_DATABASE_URL` is set. Without it, the app uses SQLite.

### Move an existing SQLite installation to PostgreSQL

1. Stop HookScope processes and any other writers on both databases. Keep a
   copy of the SQLite database and its WAL if present. Use the current HookScope
   SQLite schema. For an older source, let this release upgrade a copy first,
   then stop the process before migrating the copy.
2. Provision a fresh PostgreSQL database, install `hookscope[postgres]`, and
   set `HOOKSCOPE_DATABASE_URL` in the environment through your secret
   configuration. The role must be able to initialize the schema and own
   the target tables so it can restart their identity sequences.
3. Run `hookscope migrate --from-sqlite /path/to/hookscope.db`. The command
   reports counts for events, rules, rule history, deliveries and forwards.
   It requires empty destination tables and reads the SQLite source without
   modifying it. If the copy fails, the data and sequence changes roll back.
   The initialized PostgreSQL schema can remain for another attempt.
4. Set the same PostgreSQL URL for `hookscope serve`. Check readiness and
   compare event and delivery counts before resuming traffic. Keep SQLite
   offline as the pre-cutover snapshot.

The copy preserves event IDs, duplicate links, captured bodies, rule order
within transforms, delivery state, lease deadlines and forwarding history.
The next generated IDs are above the SQLite high-water marks, including IDs
of purged records. The migration itself sends no deliveries. When the
destination starts, its workers handle pending jobs and expired leases under
the normal at-least-once delivery rules.
