# Architecture decision: Durable forwarding with at-least-once delivery

**Status:** Event acceptance and job creation commit together. The server's
delivery worker claims due jobs, forwards them, and records job progress
with their attempt history.

## Context

Before the delivery table was used, HookScope stored the inbound event in
SQLite, evaluated forwarding rules, and
handed the matching rules to a FastAPI background task. For a normal accepted
delivery, HookScope can return HTTP 202 without waiting for a slow destination.
The response's `forwarded_to` list identifies selected rules; it does not confirm
delivery. The task records each attempt after it completes.

If the process exits after the event is stored but before the task runs, the
event survives and the work to forward it does not. A crash during a retry
delay likewise leaves no durable record of when to resume. Attempt history
cannot distinguish a rule that never matched from one whose first attempt
never finished.

## Decision

Use SQLite as the source of truth for forwarding jobs. Store the event and
one job for each eligible rule in the same transaction. Resolve the rules at
ingestion and retain the delivery configuration needed to execute each job
after a restart. Do not rematch the event against a later rule set. Keep the
existing signature checks, duplicate suppression, and rule selection
semantics. Acknowledge the accepted event only after the transaction commits.
The acknowledgement means the event and its forwarding intent are durable.
It does not mean a destination has received the request.

A job records the event and rule, attempt count, state, and
`next_attempt_at`. A worker atomically claims a due job with a time-limited
lease. It commits the claim before making the HTTP request and releases the
database transaction during network I/O. Only the current lease holder may
record the outcome. An expired lease lets another worker recover the job after
a crash. A stale worker cannot overwrite a newer worker's result.

Record successful jobs as complete. When a failure is retryable and the
retry budget remains, persist the next eligible time and release the worker
slot. Store terminal failures and expired jobs with their reason so operators
can inspect them. Bound the number of active jobs. On graceful shutdown,
stop claiming work and let active attempts finish or return their claims
when safe. Keep event data available to queued jobs until they finish or
expire so retention cannot silently discard outstanding requests.

## Delivery table

SQLite creates `deliveries` on startup for new and existing databases. Each
row has a delivery ID, an event ID, a rule name, an attempt count starting
at zero, a state starting at `pending`, and a `next_attempt_at` timestamp
in UTC Unix seconds. An index orders pending rows by scheduled time and then
by delivery ID. The existing `forwards` table remains the history of HTTP
attempts.

Startup leaves existing events and attempts intact and does not create jobs
for them. Purging an event also removes its delivery rows and forward history
in the same transaction. Automatic retention keeps events with active jobs.

Ingress selects rules against the stored, redacted event before committing.
Rejected deliveries, provider duplicates, and Slack URL verification
challenges are captured without jobs. Each job stores the selected rule's
definition, including environment variable references. Protect the SQLite
file and its backups as you would the forwarding configuration. Manual
replay continues to use its existing path.
The worker claims at most 16 due jobs from one event at a time, in delivery
order, and sends one request at a time. Unclaimed jobs stay in SQLite until
the worker is ready for another batch. The limit is per worker process.
Ingress can continue accepting new jobs while a destination is slow.
The worker renews a five-minute lease before each attempt. For a retryable
result with attempts remaining, one transaction appends the attempt, sets
the job back to pending, saves the next attempt time and clears the lease. Other due jobs can proceed
while the retry waits. The next claim continues at the next attempt
number. On startup the worker immediately polls for due pending jobs and expired
leases. It leaves unexpired leases alone, including leases held by another running
process. Future retries remain queued until due or until the job reaches its
maximum age. If the previous process exited abruptly,
the job becomes eligible when its lease expires. A restarted worker resumes
with the stored rule and attempt count. Attempts under an expired or replaced
lease cannot update job state or append attempt history. ASGI hosts that
disable lifespan use the inline background delivery fallback, which still
waits between retries.

During graceful server shutdown, the delivery worker finishes and records
its current attempt, then releases any unsent jobs in its claimed batch.
Released jobs keep their attempt counts and scheduled times, so another
worker can pick them up as soon as they are due. Shutdown waits for the
active request to return. Allow the process enough time to shut down before
forcing it to exit. After a forced exit, the lease expiry rules still apply.

The Prometheus gauge `hookscope_queue_depth` counts pending and leased jobs,
including retries scheduled for the future and jobs with expired leases
awaiting recovery. Completed jobs, dead letters and jobs marked expired are
excluded. The gauge is zero when no work is outstanding. A sustained increase
can indicate that deliveries are arriving faster than the worker can finish them.

## Job expiry

`HOOKSCOPE_DELIVERY_MAX_AGE_SECONDS` sets the maximum job age in seconds
(default `86400`, or 24 hours). Age starts at enqueue time, including for a
manual re-send. Scheduling a retry does not reset it. When a job reaches the
limit, the worker expires pending jobs, including deferred retries, and jobs
whose leases have lapsed. Before starting each request, the worker also
checks the age of its own claimed job. An attempt already in progress may
finish and record its outcome. Upgrading an existing database starts the
age clock for outstanding jobs whose original enqueue time was not stored.

Expired jobs leave the active queue while retaining their event and any
recorded attempts. Inspect expiry reasons with a read-only SQLite query:

```sql
SELECT id, event_id, rule, attempt, expiry_reason
FROM deliveries
WHERE state = 'expired'
ORDER BY id DESC;
```

`max_age_exceeded` records the age limit. `invalid_rule_snapshot` records an
unusable job configuration. Jobs already expired before the upgrade may
have no recorded reason.

## Dead letters

The dashboard and `GET /api/dead-letters` show jobs the worker marked as dead
letters after a permanent failure or after using the attempts in the job's
stored rule. Changes to a rule's retry settings do not reclassify those
jobs. Pending retries, leased jobs and expired jobs are excluded. The
current rule controls whether the dashboard offers Re-send.

Re-send queues one additional attempt through the same worker. It stores the
current rule snapshot and continues the event and rule's existing attempt
numbering. The API acknowledges the committed job with HTTP 202. The forward
history shows the result after the worker records it. A failed attempt becomes
a dead letter again. A second request for the same event and rule receives HTTP
409 while a delivery is pending or leased.

Older events without queue jobs remain visible using their attempt history.
For terminal jobs whose earlier synchronous resend was recorded only in the
history, the latest resend result is shown.

## Delivery guarantee

The worker design provides at-least-once execution for eligible work within its
retry and age limits. It does not guarantee that a permanently unavailable
destination will receive a request. A crash before the event and jobs commit
leaves neither. A crash after commit leaves jobs available for recovery,
even if the acknowledgement did not reach the provider.

If a destination applies a request and HookScope crashes before recording
success, a recovered worker can send the request again. SQLite cannot commit
atomically with an external HTTP service. Use the existing
`X-HookScope-Event-Id` on retries so a receiver can deduplicate effects by
event. Scope that key to the sending HookScope instance and the integration
or rule when several rules can target the same receiver. A receiver should
record the key with the effect it protects.

## Alternatives and tradeoffs

- Keep background tasks. This keeps the implementation small, but an
  acknowledged event can lose its forwarding work on a process exit.
- Forward before responding. This puts destination latency and availability
  on the webhook request path and still leaves ambiguity if the destination
  acts but the acknowledgement is lost.
- Publish to a separate broker. A broker can serve a larger deployment, but
  writing the event and publishing the job introduces a second failure
  boundary unless the application also uses an outbox. SQLite lets HookScope
  start with a single transaction and one operational dependency.

A durable queue adds database writes, lease recovery, and a backlog that
needs monitoring. Exercise the recovery path by interrupting a worker after
claiming a job and before recording success. Verify that a committed job
becomes claimable again, a stale claim cannot change its state, and retries
reuse the event ID.

## Durable delivery soak test

From a checkout with the development requirements installed, run:

```sh
python -m scripts.soak_delivery --events 2000 --rate 250
```

The harness seeds one quarter of the jobs into temporary SQLite storage while
the worker is offline. It opens that database in a new app instance, starts
the lifespan worker, and submits the rest as signed GitHub requests. The
in-process destination returns HTTP 503 on the first attempt for every tenth
event. The harness checks each job and its ordered attempt history, confirms
one successful destination request per event and requires the queue to drain.
A mismatch or a drain timeout exits with an error.

The reported inlet rate is a pacing target. Each request waits for its response
before the next one starts. The p95 measures ingress response latency for the
signed requests, and elapsed time includes worker startup, ingress and drain.
Both transports run in process with one worker and a synthetic destination.
Use these results to check queue behavior; they do not measure production
capacity or simulate a process crash. CI runs the same harness with 40 events.

A local Python 3.12 run on December 14, 2026 produced these results:

| Measure | Result |
|---|---:|
| Jobs recovered from SQLite | 500 |
| Signed webhook requests accepted | 1,500 |
| Completed deliveries | 2,000 of 2,000 |
| Jobs retried after HTTP 503 | 200 |
| Persisted forward attempts | 2,200 |
| Final queue depth | 0 |
| Ingress p95 | 57.09 ms |
| Elapsed time | 45.12 s |
