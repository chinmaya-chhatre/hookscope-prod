# SQLite and PostgreSQL storage performance

This comparison uses 200,000 synthetic events per backend. Both databases ran on
the same Linux host with Python 3.12.16, SQLite 3.55.0 in WAL mode, and PostgreSQL
16.2 over a local connection with a one-connection pool. These are measurements
from one run. Reproduce the workload on your own storage and network before using
the numbers for capacity planning.

| Operation | SQLite p50 (ms) | SQLite p95 (ms) | PostgreSQL p50 (ms) | PostgreSQL p95 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Latest events | 0.459 | 2.497 | 1.817 | 4.535 |
| Events filtered by source | 0.545 | 3.132 | 3.131 | 5.244 |
| Next page by event ID | 0.463 | 2.564 | 1.743 | 4.988 |
| Rare literal substring | 72.565 | 140.861 | 786.058 | 1024.099 |

The single-client write sample sustained **237.6 events/sec in SQLite** and
**853.3 events/sec in PostgreSQL** with the databases already populated. The
indexed list queries were fast on both backends in this run. The rare substring
query was the slowest on both because it had to look through the stored payloads
for one matching event near the beginning of the dataset.

## Workload and reproduction

From a HookScope checkout, install the PostgreSQL extra and point the harness at
a disposable, empty PostgreSQL database. The harness creates and populates the
`hookscope` schema and leaves the PostgreSQL data in place. Use a fresh database
for each run. SQLite uses a temporary file that the harness removes on exit.

```bash
pip install '.[postgres]'
# Set HOOKSCOPE_BENCHMARK_POSTGRES_URL to your disposable database URL.
python -m scripts.benchmark_storage --events 200000 --read-repeats 30
```

Use `--sqlite-directory` to place the temporary file on the filesystem you want
to measure. The command emits JSON with the runtime versions and timings.

- The fixture rotates through four webhook sources with roughly 580 bytes of JSON
  per event. Seeding uses bulk SQL and is excluded from the timings.
- Each read uses the storage API's default 50-event page. The harness warms each
  query once and records 30 individual calls. The substring appears in one body
  and exercises the storage API's literal body and header search.
- Writes time 200 consecutive calls to the storage API, with one event per
  transaction. SQLite uses its default WAL settings and PostgreSQL uses the test
  server's defaults. The numbers reflect those settings and their durability
  behavior.
- The workload measures storage calls from one client. HTTP overhead, concurrent
  workers, and network latency to a remote database are outside this measurement.
