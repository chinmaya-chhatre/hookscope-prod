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
