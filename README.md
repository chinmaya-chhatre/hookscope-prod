# HookScope

[![CI](https://github.com/chinmaya-chhatre/hookscope-prod/actions/workflows/ci.yml/badge.svg)](https://github.com/chinmaya-chhatre/hookscope-prod/actions/workflows/ci.yml)

**Capture, verify and inspect incoming webhooks.** HookScope is a small self-hosted
tool for debugging webhook integrations: point a provider (GitHub, Stripe, or
anything that signs with HMAC) at it, and see every delivery with its headers,
payload and whether the signature checked out.

It came out of a very common integration problem: *"the webhook isn't working"*
usually means one of a wrong secret, a proxy re-encoding the body, clock skew, or
a replayed request. HookScope makes each of those visible.

## Features

- `POST /hooks/{source}` receiver for `github`, `stripe`, `shopify`, `slack`, `twilio`, `svix` and `generic` signed webhooks
- Signature verification with constant-time comparison
  - GitHub `X-Hub-Signature-256`
  - Stripe `Stripe-Signature` including timestamp tolerance (replay protection)
  - Shopify `X-Shopify-Hmac-Sha256` (base64 digest)
  - Slack `X-Slack-Signature` with `X-Slack-Request-Timestamp` tolerance; the Events API
    `url_verification` handshake is answered automatically
  - Twilio `X-Twilio-Signature` (HMAC-SHA1 of the request URL plus sorted form parameters,
    or the `bodySHA256` query parameter for JSON bodies)
  - Svix / [Standard Webhooks](https://www.standardwebhooks.com/) `svix-signature` or
    `webhook-signature` (`v1,<base64>` of `id.timestamp.body`, timestamp tolerance, multiple
    signatures for secret rotation)
  - Generic `X-Signature`
  - `GET /api/providers` lists them with the webhook path, the secret variable, whether it is set, and where each reads the event type and the provider's own delivery id from; that delivery id (`X-GitHub-Delivery`, Stripe's `evt_...`, ...) is added to the `event received` log line so an event can be matched to the provider's dashboard
  - `POST /api/providers/<name>/test` sends a correctly signed sample through the normal pipeline (verified, stored, forwarded by your rules) using the provider's configured secret, so rules and the dashboard can be tried without waiting for the provider (the dashboard's **Send a test event** panel calls it); the signature never leaves the server (`409` if the secret is not set)
- Rejected deliveries return `401` **but are still stored**, so you can see why they failed
  and the reason is explained: each rejected event carries a `diagnosis` (`cause`, `message`, `fix`, e.g. "the signature is valid if `HOOKSCOPE_SECRET_STRIPE` has the `whsec_` prefix added"), stored with the event, returned in the `401` answer and by `GET /api/events` and `GET /api/events/{id}`, and logged as `cause` (the causes are explained in [docs/troubleshooting.md](docs/troubleshooting.md)); the dashboard shows it as a **Why did this fail?** panel above the body, on the list and on the event's own page
- Web dashboard with per-source tabs, text search, date-range and signature-status filters, pretty-printed JSON and one-click replay, with "Older events" paging through the full history and a shareable page per event (`/events/{id}`) with a **Copy as curl** button that rebuilds the original request (`GET /api/events/{id}/curl`; credential headers are never stored, so they are left out)
- A browser-only [signature lab](docs/demo/README.md) that signs a sample for every provider and lets you try to break it
- Structured logs: set `HOOKSCOPE_LOG_FORMAT=json` for one JSON object per line (`HOOKSCOPE_LOG_LEVEL` sets the level), each carrying the request id, so a delivery can be followed from its access line through its forwards; event bodies, headers and secrets are never logged
- SQLite in WAL mode by default: the dashboard and API read while deliveries are being stored, and writers wait their turn (`HOOKSCOPE_DB_BUSY_TIMEOUT_MS`) instead of failing with "database is locked"
- Health endpoints for orchestrators: `GET /healthz` is a free liveness check; `GET /readyz` is a readiness check that proves the database accepts writes (without adding rows), answering 503 with the reason when it does not, so a load balancer stops routing to an instance that cannot store events
- Request IDs: every response carries `X-Request-ID` (the caller's if it is short and made of safe characters, otherwise a generated one), it is stored on the event, shown on the event page and passed on to forward targets, so one delivery can be followed across your logs
- Optional password protection for the dashboard, API and metrics (providers stay signature-only)
- Hardening for a public `/hooks/*`: request bodies are size-capped (`413`, default 5 MiB) and
  credential headers (`Authorization`, `Cookie`, ...) are redacted, never stored or forwarded
- Retention: automatic purging by age and/or event count, plus an on-demand `POST /api/purge`
- One-step deploys: Dockerfile with a non-root entrypoint, `fly.toml` and a Render `render.yaml`
- Prometheus metrics at `GET /metrics`: deliveries by source and verification result,
  signature failures by source and diagnosed cause, forward attempts by rule and outcome, and the
  dead-letter count
- Typed JSON API: every endpoint's request and response is described by a Pydantic model, so
  `/openapi.json` and the interactive `/docs` show exact schemas, including error bodies, with
  grouped, summarised operations and request examples (behind the admin password when one is set).
  `GET /api/events`, `GET /api/events/{id}`. Both include `delivery_id`, the ID supplied by the provider
  when available at capture time. Older events can have a null value. Both also expose `duplicate_of`,
  the original capture ID for a repeat delivery. HookScope stores repeats and suppresses their automatic
  forwards when a retained capture has the same source, delivery ID and accepted verification status.
  A rejected delivery or one without a provider ID cannot claim a match. A repeat can still reference a
  purged original while another matching capture remains. Manual replay remains available.
  The dashboard labels repeats with **Duplicate of #ID** in the list and event details. Select
  **Duplicates only** to narrow the list alongside the other filters.
  `/api/events` filters with `source`,
  `verification`, `q` (case-insensitive text in the body or headers) and `since` / `until`
  (ISO dates or datetimes, UTC unless an offset is given; a date-only `until` covers the whole day).
  Results are paged by cursor: when more events match, the response carries an `X-Next-Cursor` header;
  pass its value as `before_id` to get the next page (stable while new events arrive).
  Events whose body is not valid UTF-8 also carry `body_base64` with the exact bytes received
  (`body` then shows a readable but lossy decoding); it is `null` otherwise.
- Replay any captured event to another URL with its original headers and exact body bytes
  (including non-UTF-8 payloads), so signatures still verify
- Forwarding rules: fan accepted events out to one or more URLs by source and event type,
  with every attempt recorded (`GET /api/events/{id}/forwards`) and shown in the dashboard
- Forward retries: re-send failed forwards with exponential backoff, honouring `Retry-After`
- Dead letters: forwards that exhausted their retries (or failed permanently) are listed in the
  dashboard and `GET /api/dead-letters`, with one-click re-send
- Slack forwarding: post a readable event summary (repo, sender, PR, Stripe amount...) to a
  Slack incoming webhook
- Payload transforms: reshape a provider payload into your own schema with JSONPath mappings
  (including wildcards, `..` recursive descent and `[?(...)]` filters) before forwarding it
- Transform preview: try a rule's transform (or an ad-hoc one) against any stored event,
  from the dashboard or with `POST /api/events/{id}/transform-preview`
- SQLite storage, Docker image, CI on every push

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

export HOOKSCOPE_SECRET_GITHUB=dev-secret
python -m hookscope serve            # http://127.0.0.1:8000
```

`python -m hookscope serve` is a thin wrapper around uvicorn. A flag overrides the matching `HOOKSCOPE_*`
variable for that run: `--host`, `--port` (default `$PORT`, else 8000), `--db`, `--rules`, `--log-format`,
`--log-level`, `--max-body-bytes`, and `--proxy-headers` for use behind a load balancer. Secrets are
deliberately not flags (they would show up in the process list): set `HOOKSCOPE_SECRET_<SOURCE>`.
`python -m hookscope serve --check` validates the configuration, prints what would run and exits; a bad
setting stops the start with every mistake listed (exit status 2). During development
`uvicorn hookscope.main:app --reload` still works.

`python -m hookscope send <provider>` posts a correctly signed sample to a running HookScope (`--url`, default
`http://127.0.0.1:8000`) and prints the answer. `--scenario` picks what to send: `good` (default), `bad-secret`
(signed with another secret), `tampered` (body changed after signing), `stale-timestamp` (signed an hour ago;
Stripe, Slack and Svix only) or `all`. It signs with `--secret`, else `HOOKSCOPE_SECRET_<PROVIDER>`, else a
demo value, and exits 0 when the answer is the expected one (`202` for good, `401` for the rest), so it works
as a smoke test after a deploy.

`python -m hookscope tail` follows the events a running HookScope has stored, oldest first, one line each:
id, time (UTC), source, signature result, event type and, for a rejected event, its diagnosis. It shows the last
10 first (`--last N`, `0` for none), then new ones as they arrive (`--interval`, default 1 second; a burst of
more than a page is not lost). `--source` and `--verification` filter, `--json` prints one JSON object per
line exactly as `GET /api/events` returns it (handy with `jq`), and `--no-follow` shows the last events and
exits. With a dashboard password set, give it in `HOOKSCOPE_ADMIN_PASSWORD`. A server that restarts is waited
for; a wrong password stops it with advice.

`python -m hookscope replay <id> --to <url>` sends a stored event, with its body and original headers (signature
included), to a URL and prints what the target answered: `HTTP 200 in 12 ms` and the start of its response. The
exit status is 0 when the target answered below 400, 1 when it failed or was unreachable, and 2 when HookScope
itself could not do it (unknown event, a URL that is not http(s), a wrong password). `--json` prints the API's
answer. It is the command-line twin of the dashboard's **Replay** button.

In another terminal, send a signed sample event, then open http://localhost:8000:

```bash
python -m hookscope send github                      # 202, valid
python -m hookscope send github --scenario bad-secret  # 401, signature mismatch
python -m hookscope send stripe --scenario all      # good, bad-secret, tampered, stale-timestamp
```

### Replaying an event

Re-send a captured delivery to a local dev server or staging endpoint, without
asking the provider to send it again:

```bash
curl -X POST http://localhost:8000/api/events/1/replay \
  -H 'Content-Type: application/json' \
  -d '{"target_url": "http://localhost:3000/webhooks/github"}'
```

You can also replay from the dashboard: expand an event, enter a target URL and
click **Replay**. The last target URL is remembered in your browser.

The body and original headers (including the signature) are forwarded, plus an
`X-HookScope-Replay: <event id>` header so the target can tell replays apart. The
response reports the target's status code, latency and the start of its response
body; `502` means the target could not be reached at all.

> HookScope sends replays to whatever URL you give it, so never expose the API publicly
> without a password (see [Security](#security)).

### Forwarding rules

Fan accepted deliveries out to other services automatically. Put rules in a JSON
file and point `HOOKSCOPE_RULES` at it:

```json
{
  "rules": [
    {"name": "billing", "source": "stripe", "event_types": ["invoice.paid"],
     "target_url": "https://billing.internal/webhooks/stripe"},
    {"name": "ci", "source": "github", "event_types": ["push", "pull_request"],
     "target_url": "http://localhost:3000/github"},
    {"name": "audit", "target_url": "https://audit.internal/hooks"}
  ]
}
```

- `source` and `event_types` are optional; leaving one out matches everything.
- The event type is GitHub's `X-GitHub-Event` header, Shopify's `X-Shopify-Topic` header
  (e.g. `orders/create`), the inner `event.type` of Slack `event_callback` payloads
  (e.g. `app_mention`), or the JSON body's `type` field for Stripe, Svix and generic sources.
- Only accepted events (`valid` or `no_secret`) are forwarded; rejected deliveries never are.
- Forwarding runs after HookScope has answered the provider, so a slow target never
  delays the delivery. The receive response lists the matched rules in `forwarded_to`.
- Each forward includes `X-HookScope-Forward: <rule name>` and `X-HookScope-Event-Id`, the stored capture ID.
  The event ID is the same across rules, automatic retries and manual re-sends of that capture.
  HookScope sets the header itself, replacing any sender-supplied value. Targets that receive
  events from several HookScope databases should include the instance in their deduplication key.
  Results (status code, latency, error) are available from `GET /api/events/{id}/forwards`,
  and `GET /api/rules` shows the loaded rules.
- The dashboard lists each event's forward attempts (rule, target, status, latency) and
  flags events with failed forwards in the event summary.

An invalid rules file stops HookScope at startup with a message naming the bad rule.

#### Circuit breaker for forwarding targets

After five consecutive transient failures to the same target URL, HookScope pauses
rule forwards to that URL for 30 seconds. Connection failures and HTTP 408, 425,
429 and 5xx responses count. A non-transient response resets the failure count.
Rules using the same target URL share the circuit, including manual rule re-sends.

The first eligible forward after the cooldown is the probe. Other forwards stay
blocked while it runs. A transient probe failure starts a new cooldown. Any other
response closes the circuit and still uses the normal delivery status handling.
A blocked forward makes no network request and appears in dead letters for manual
re-send. Circuit state is kept in memory per application process and resets on
restart. Direct replay to a supplied URL uses the replay endpoint independently.

#### Retrying failed forwards

By default each forward is attempted once. Give a rule a `retry` policy to re-send
transient failures with exponential backoff:

```json
{"name": "ci", "source": "github", "target_url": "http://localhost:3000/github",
 "retry": {"attempts": 4, "backoff_seconds": 2, "max_backoff_seconds": 60}}
```

- Retried: no response at all (connection refused, timeout), `408`, `425`, `429` and `5xx`.
  Successes and other `4xx` responses are final.
- The wait after attempt *n* is `backoff_seconds × 2^(n-1)` (2 s, 4 s, 8 s above), raised to
  the target's `Retry-After` (seconds or an HTTP date) when it sends one, and capped at
  `max_backoff_seconds`.
- `attempts` is 1–10; `backoff_seconds` defaults to 1 and `max_backoff_seconds` to 60
  (at most 3600). `"retry": 3` is short for `{"attempts": 3}`.
- Every attempt is stored with its `attempt` number, in the forwards API and the dashboard.
  All matched rules get their first attempt immediately; a rule that is backing off does
  not delay the others.
- Pending retries survive a restart in the [durable delivery queue](docs/durable-delivery.md).

#### Dead letters and re-sending

A queued forward becomes a *dead letter* when it runs out of attempts or fails
permanently. Pending and leased deliveries stay off the list. For older forwards
without queue records, HookScope uses the attempt history. The dashboard and
API both show the dead-letter list:

```bash
curl http://localhost:8000/api/dead-letters
curl -X POST http://localhost:8000/api/events/1/forwards/ci/resend
```

Re-send saves a job for one additional attempt using the rule as configured when
you request it. The API answers `202 Accepted` with `delivery_id`, `event_id`,
`rule` and `state: "queued"`. Check `GET /api/events/1/forwards` for the actual
result. While the job waits or runs, it leaves the dead-letter list. A failed
re-send appears there again with its new result.

The API answers `409` if the rule is disabled or the same event and rule already
have a delivery in progress. It answers `404` when the event, rule or original
forward is missing. An entry with a removed rule remains visible but cannot be
re-sent.

#### Sending events to Slack

Add `"format": "slack"` to a rule and use a Slack
[incoming webhook](https://api.slack.com/messaging/webhooks) URL as the target:

```json
{"name": "gh-to-slack", "source": "github", "event_types": ["pull_request", "push"],
 "format": "slack", "target_url": "https://hooks.slack.com/services/T000/B000/XXXX"}
```

Instead of the raw payload, HookScope posts a short message with the source, event type
and event id, the fields you usually look for first (GitHub repository, sender, action,
ref, PR/issue number and title, commit count; Stripe object id, amount, status and test
mode; `id`/`type` for generic payloads), and the verification status and rule name.
The provider's headers, including its signature, are not sent to Slack. The default
`"format": "raw"` keeps the original forwarding behaviour.

#### Transforming payloads

Add a `transform` to a rule to forward your own JSON document instead of the provider's
payload. Each key maps to a JSONPath expression over the event body, an `@` reference to
event metadata, or a nested object:

```json
{"name": "orders", "source": "stripe", "event_types": ["checkout.session.completed"],
 "target_url": "https://orders.internal/events",
 "transform": {
   "order_id": "$.data.object.id",
   "amount": "$.data.object.amount_total",
   "items": "$.data.object.line_items.data[*].price.id",
   "meta": {"source": "@source", "type": "@event_type", "hookscope_id": "@event_id"}
 }}
```

- Supported JSONPath: `$`, `.key`, `['key']`, `[n]` (negative counts from the end), the
  wildcards `[*]` / `.*`, and recursive descent `..` (`$..id` finds every `id` at any depth;
  `$..[0]` and `$..*` work too), and filters `[?(...)]`. A path with a wildcard, `..` or a
  filter returns a list of every match; any other path returns one value, or `null` when
  nothing matches (or the body isn't JSON).
- Filters keep the list elements (or object values) that match a condition, where `@` is
  the element: `$.commits[?(@.author.name == 'octocat')].id`, `$..[?(@.amount > 1000)]`,
  `$.labels[?(@ == 'bug')]`. Compare `@` paths (`.key`, `['key']`, `[n]`) with each other or
  with strings, numbers, `true`, `false` and `null` using `==` `!=` `<` `<=` `>` `>=`; a bare
  `@.key` tests that the field exists; combine conditions with `&&`, `||`, `!` and
  parentheses. Types are kept apart (`true` isn't `1`, `"3"` isn't `3`), `<`/`>` only compare
  two numbers or two strings, and a missing field equals nothing, so `@.x != 1` also keeps
  elements without `x`.
- Metadata references: `@source`, `@event_type`, `@event_id`, `@received_at`, `@verification`.
- The transformed document is sent as `application/json` with `X-HookScope-Forward`. The
  provider's headers are dropped, since its signature would not match the new body.
- A transform can't be combined with `"format": "slack"`. Invalid paths stop HookScope at
  startup with a message naming the rule.

To check a mapping before relying on it, preview it against an event HookScope has
already captured. Send either the name of a loaded rule or an ad-hoc `transform`:

```bash
curl -X POST http://localhost:8000/api/events/1/transform-preview \
  -H 'Content-Type: application/json' -d '{"rule": "orders"}'

curl -X POST http://localhost:8000/api/events/1/transform-preview \
  -H 'Content-Type: application/json' \
  -d '{"transform": {"order_id": "$.data.object.id", "type": "@event_type"}}'
```

The response holds the `output` document that would be forwarded, the event's
`event_type`, and for a rule, `matches`: whether that rule would actually forward this
event (source, event type and verification status). Nothing is sent anywhere. An invalid
mapping or a rule without a transform returns `422`; an unknown event or rule, `404`.

The dashboard has the same preview under each event: pick a rule to preview its transform
(its mapping is shown so you can see what it does), or write a mapping as JSON. Editing a
rule's mapping switches to an ad-hoc preview, so you can start from a rule and try changes
before putting them in the rules file.

### Metrics

`GET /metrics` serves Prometheus text format, with no extra dependencies:

| Metric | Type | Labels |
|---|---|---|
| `hookscope_deliveries_total` | counter | `source`, `verification` (`valid`, `invalid`, `unsigned`, `no_secret`) |
| `hookscope_signature_failures_total` | counter | `source`, `cause` (the diagnosis: `missing_signature`, `wrong_provider`, `stale_timestamp`, `secret_whitespace`, `body_reencoded`, ..., `unexplained`, or `undiagnosed` for events stored before diagnoses existed) |
| `hookscope_forward_attempts_total` | counter | `rule`, `outcome` (`success` = 2xx, else `failure`) |
| `hookscope_dead_letters` | gauge | none |
| `hookscope_forward_circuit_state` | gauge | `rule`, `state` (`closed`, `open`, `half_open`) |
| `hookscope_info` | gauge | `version` |

Circuit state is process-local and resets on restart. The rules dashboard shows the same
state for rules sharing a target. The gauge emits 1 for the current state and 0 for
the other two states per effective rule, including paused ones. It uses rule names
without exposing target URLs. Half-open includes both an eligible probe and a
probe in progress. Viewing the dashboard or scraping metrics never sends a probe.

Delivery and forward counts are read from SQLite on each scrape, so they survive restarts. Every known
source/status pair is exported even at 0, so rates and alerts work from the start:

```yaml
scrape_configs:
  - job_name: hookscope
    static_configs:
      - targets: ["localhost:8000"]
    # Only needed when HOOKSCOPE_ADMIN_PASSWORD is set (any username works):
    basic_auth:
      username: prometheus
      password: <HOOKSCOPE_ADMIN_PASSWORD>
```

For example, alert when signatures start failing:
`sum by (source) (rate(hookscope_deliveries_total{verification="invalid"}[5m])) > 0`.
Series of `hookscope_signature_failures_total` appear with a source's first failure of each cause, so the
cause label tells you what to fix: `sum by (source, cause) (increase(hookscope_signature_failures_total[1h])) > 0`.

### API errors

Every error the JSON API answers with has one shape, whatever its status:

```json
{"error": {"code": "event_not_found", "message": "event not found", "request_id": "8f3a..."}}
```

`code` is stable, so programs can switch on it; `message` is for people and may be reworded;
`request_id` is the `X-Request-ID` of the request, to quote in a bug report or search the logs for.
Validation errors (422) add `details`, one entry per invalid field (`{"field": "query.limit",
"message": ..., "type": ...}`). Unexpected failures answer 500 `internal_error` and never expose internals.

| Code | Status | When |
|---|---|---|
| `validation_error` | 422 | A parameter or body field is missing or the wrong type (see `details`) |
| `event_not_found` | 404 | No event with that id |
| `rule_not_found`, `forward_not_found` | 404 | No such forwarding rule, or the event was never forwarded by it |
| `unknown_source` | 404 | `POST /hooks/<source>` with a source HookScope does not support |
| `payload_too_large` | 413 | The body is over `HOOKSCOPE_MAX_BODY_BYTES` |
| `headers_too_large` | 431 | More than `HOOKSCOPE_MAX_HEADERS` headers, or over `HOOKSCOPE_MAX_HEADER_BYTES` in total |
| `authentication_required` | 401 | The admin password is set and the request has none (or a wrong one) |
| `invalid_date`, `invalid_target`, `invalid_purge`, `invalid_transform`, `invalid_transform_request`, `rule_has_no_transform` | 422 | The request is well formed but cannot be done |
| `no_retention_policy` | 400 | `POST /api/purge` with no rule and no configured policy |
| `not_found`, `method_not_allowed` | 404, 405 | No such endpoint, or the wrong HTTP method for it |
| `internal_error` | 500 | A bug; the `request_id` finds it in the logs |

Two things are not errors in this sense: a webhook delivery that fails its signature check still answers
with its usual receipt (`401` with `verification: "invalid"`, and the event is stored), and a replay to
an unreachable target answers `502` with the delivery result, whose `error` field is the text
of what went wrong at the target.

### Docker

```bash
docker build -t hookscope .
docker run -p 8000:8000 -e HOOKSCOPE_SECRET_GITHUB=dev-secret -v hookscope-data:/data hookscope
```

The app runs as a non-root user, listens on `$PORT` (default 8000) and trusts
`X-Forwarded-*` headers, so it works behind a load balancer as-is. Hosted volumes are
usually mounted owned by root, so the entrypoint (`deploy/entrypoint.sh`) hands the
database directory to the `hookscope` user before dropping privileges.

### Docker Compose with PostgreSQL

For a local stack, create an `.env` file in the repository root. Replace both
example values with different strong passwords. Keep the file private.

```dotenv
HOOKSCOPE_POSTGRES_PASSWORD=replace-with-a-database-password
HOOKSCOPE_ADMIN_PASSWORD=replace-with-an-admin-password
```

Start the stack and wait for the writable database check:

```bash
docker compose up --build --wait
curl -fsS http://127.0.0.1:8000/readyz
```

Open <http://127.0.0.1:8000/> and sign in with any username and the admin
password. Set `HOOKSCOPE_HTTP_PORT` in `.env` to change the local port. Only
HookScope publishes a port, bound to localhost. The Compose build includes the
PostgreSQL driver. The plain Docker build above defaults to SQLite.

`docker compose down` stops the stack and preserves the PostgreSQL data volume.
`docker compose down --volumes` deletes that volume and all stored events and
rules. PostgreSQL applies its initial password when the volume is first created.
To change it on an existing volume, update the database role and the Compose
setting together.

## Deploy

### Fly.io

`fly.toml` is ready to use: a 1 GB volume for the SQLite database, a `/healthz` health
check, HTTPS only, machines that stop when idle, and a 7-day / 5,000-event retention
policy suitable for a public demo.

```bash
fly launch --copy-config --no-deploy --name <your-app-name>   # or edit `app` in fly.toml
fly volumes create hookscope_data --size 1 --region iad
fly secrets set HOOKSCOPE_ADMIN_PASSWORD=... HOOKSCOPE_SECRET_GITHUB=... HOOKSCOPE_SECRET_STRIPE=...
fly deploy
```

Then point a provider at `https://<your-app-name>.fly.dev/hooks/<source>`. Secrets are
set with `fly secrets` so they never live in the repo; use one machine, since SQLite on a
volume is not shared between machines.

In WAL mode SQLite keeps two extra files next to the database (`hookscope.db-wal` and
`hookscope.db-shm`). They belong together: back up with `sqlite3 hookscope.db ".backup copy.db"`,
or copy all three files while HookScope is stopped, and keep the database on a local disk or
volume rather than NFS (or set `HOOKSCOPE_DB_JOURNAL_MODE=delete`).

### Render

`render.yaml` is a Render Blueprint: in the dashboard choose **New → Blueprint** and pick
this repository. It builds the Docker image, mounts a 1 GB disk at `/data`, checks
`/healthz`, and applies the same demo retention policy. Render prompts for
`HOOKSCOPE_ADMIN_PASSWORD`, `HOOKSCOPE_SECRET_GITHUB` and `HOOKSCOPE_SECRET_STRIPE` (they are `sync: false`, so no
values live in the repo); add other `HOOKSCOPE_SECRET_*` variables under **Environment**.
Persistent disks need a paid instance; on the free plan remove the `disk` block and data
resets on every deploy.

## Configuration

All settings are read from the environment once, at startup (`hookscope/config.py`). Invalid
values stop the app with one error that lists every problem, not just the first.

| Variable | Purpose | Default |
|---|---|---|
| `HOOKSCOPE_DB` | SQLite file path | `hookscope.db` |
| `HOOKSCOPE_DATABASE_URL` | PostgreSQL connection URL. When set, the server uses PostgreSQL instead of the SQLite file. | unset |
| `HOOKSCOPE_DB_JOURNAL_MODE` | `wal` or `delete` (the classic journal, for network filesystems where WAL does not work) | `wal` |
| `HOOKSCOPE_DB_BUSY_TIMEOUT_MS` | How long a connection waits for the database when another writer holds it | `5000` |
| `HOOKSCOPE_LOG_FORMAT` | `text` or `json` (one JSON object per line, with the request id) | `text` |
| `HOOKSCOPE_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL` | `INFO` |
| `HOOKSCOPE_SECRET_GITHUB` | GitHub webhook secret | unset |
| `HOOKSCOPE_SECRET_STRIPE` | Stripe endpoint signing secret (`whsec_...`) | unset |
| `HOOKSCOPE_SECRET_SHOPIFY` | Shopify app client secret (signs webhooks) | unset |
| `HOOKSCOPE_SECRET_SLACK` | Slack app signing secret | unset |
| `HOOKSCOPE_SECRET_TWILIO` | Twilio account auth token | unset |
| `HOOKSCOPE_MAX_BODY_BYTES` | Largest webhook body accepted on `/hooks/*` (larger gets `413`) | `5242880` (5 MiB) |
| `HOOKSCOPE_MAX_HEADERS` | Most request headers accepted on `/hooks/*` (more gets `431`) | `100` |
| `HOOKSCOPE_MAX_HEADER_BYTES` | Most total header bytes accepted on `/hooks/*` (more gets `431`) | `32768` |
| `HOOKSCOPE_ADMIN_PASSWORD` | Admin password for the dashboard, JSON API and `/metrics` | unset (open) |
| `HOOKSCOPE_DASHBOARD_READ_PASSWORD` | Optional password for event inspection and read-scoped API routes | unset |
| `HOOKSCOPE_SESSION_SECRET` | Shared signing key for dashboard sessions across workers and restarts | random per process |
| `HOOKSCOPE_SECRET_SVIX` | Svix / Standard Webhooks endpoint secret (`whsec_...`) | unset |
| `HOOKSCOPE_SECRET_GENERIC` | Shared secret for `X-Signature` | unset |
| `HOOKSCOPE_RULES` | Path to a JSON file of forwarding rules | unset (no forwarding) |
| `HOOKSCOPE_RETENTION_DAYS` | Delete events older than this many days (decimals allowed) | unset (keep forever) |
| `HOOKSCOPE_MAX_EVENTS` | Keep only the newest N events | unset (no cap) |
| `HOOKSCOPE_PURGE_INTERVAL_SECONDS` | Minimum time between automatic purges | `300` |

A source without a secret accepts every delivery and marks it `no_secret`.

Retention runs in the background after incoming deliveries, at most once per purge
interval, and removes expired events together with their forward attempts. A burst can
briefly exceed `HOOKSCOPE_MAX_EVENTS` until the next purge; set the interval to `0` to
enforce the limits after every delivery. Invalid values stop the app at startup.

To clean up on demand, `POST /api/purge` applies the configured policy immediately, or
takes one-off rules: `{"older_than": "2026-10-01", "keep_last": 1000}` (either is
optional; an event goes if either rule says so). It returns `{"removed": n, "remaining": m}`.

Twilio signs the exact public URL it calls, so behind a reverse proxy or TLS terminator
run uvicorn with `--proxy-headers --forwarded-allow-ips='*'` (or your proxy's IP) so the
scheme and host HookScope sees match what Twilio signed.

## Security

By default everything is open, which is fine on localhost. Before exposing HookScope to
a network, set `HOOKSCOPE_ADMIN_PASSWORD`: the dashboard, `/api/*` (including replay and
purge) and `/metrics` then require credentials, while `/hooks/*` stays public (providers
are authenticated by their signatures) and so do `/healthz` and `/readyz` (load balancer and orchestrator checks).

- Browsers open the dashboard sign-in page at `/login` when password protection is enabled.
  Sign in with the admin or read-only password. The signed session cookie expires after eight hours.
  Set a long random `HOOKSCOPE_SESSION_SECRET` shared by all workers to keep sessions valid
  across restarts and requests to different workers. Serve the dashboard over HTTPS and configure
  trusted proxy headers when terminating TLS at a proxy.
- Scripts can send `Authorization: Bearer <password>` or `curl -u anyone:<password>`.
- To give someone read-only dashboard access, set `HOOKSCOPE_DASHBOARD_READ_PASSWORD`
  to a different password from `HOOKSCOPE_ADMIN_PASSWORD`, then share only the read-only password.
  Viewers can browse, search and inspect events, copy a captured request as curl, and use read-scoped
  API routes. They receive `403` when attempting replay, resend, purge or other restricted operations.
  Their dashboard hides those controls and the Rules view.
- Comparison is constant-time; unauthenticated requests get `401` with a `WWW-Authenticate`
  challenge. Use a long random password and serve over HTTPS (Fly.io and Render do).
- Create API tokens with [`hookscope token`](docs/cli-token.md) and send them as
  `Authorization: Bearer <token>`.
  `read` allows event inspection, provider listing and metrics. `replay` adds replay and resend.
  `admin` adds purge, provider testing, rule configuration and previews. These scopes are
  cumulative and apply to the API. API documentation requires admin access when protection is enabled.
  Existing API tokens upgrade to `read`.
- Unknown or revoked API tokens receive `401`. A valid token without the required scope
  receives `403`. Keep password protection enabled on network deployments to require
  credentials for protected routes.
- Webhook secrets (`HOOKSCOPE_SECRET_*`) are separate: they only verify provider signatures.
- Credential headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`) on incoming
  webhooks are stored as `[redacted]` and never replayed or forwarded, so a token a sender
  includes cannot leak through the dashboard, a backup or another host. Providers are
  verified by signature, which is kept. Events stored by earlier versions keep their old
  headers until purged (`POST /api/purge`), though replay and forwarding already skip them.
- `/hooks/*` has to stay open to the internet, so request bodies are capped at
  `HOOKSCOPE_MAX_BODY_BYTES` (default 5 MiB). Oversized bodies get `413` and are neither
  buffered nor stored, even when sent chunked without a `Content-Length`. Put a rate limit
  at your proxy or CDN if you expect abuse.

## Architecture

```
provider ──POST /hooks/{source}──▶ FastAPI ──▶ signatures.verify() ──▶ EventStore (SQLite)
                                                                         │
                          browser ◀── dashboard / JSON API ◀─────────────┘
```

- `hookscope/signatures.py` — one pure function per provider, easy to unit test
- `hookscope/cli.py` — the `hookscope` command line (`python -m hookscope serve`, `send`, `tail` and `replay`); `serve` flags override the `HOOKSCOPE_*` environment
- `hookscope/troubleshooting.py` — generates `docs/troubleshooting.md`, the guide to every diagnosed cause, from the detector registry (`python -m hookscope.troubleshooting`); a test fails when the guide is out of date
- `hookscope/diagnostics.py` — explains why a signature check failed (`Diagnosis(cause, message, fix)`): a registry of small detectors that runs only for rejected deliveries; detectors so far: a request sent to the wrong provider's endpoint (it carries another provider's headers), a body that was re-encoded on the way (re-verifies variants: compact or pretty JSON, key order, non-ASCII escaping, trailing newline, CRLF, BOM), a timestamp outside the window (Stripe, Slack, Svix: how many seconds old or in the future, and whether the clock or a replay is the likelier cause), a Twilio request whose signed URL differs from the one HookScope saw (scheme, host from a proxy's forwarding headers, trailing slash, port, query order; it says which URL was signed), a secret with a stray newline, whitespace or quotes, a signature made with the wrong algorithm or encoding (a SHA-1 digest, base64 where hex is expected, GitHub's older `X-Hub-Signature` only), a Stripe secret missing its `whsec_` prefix or a Svix secret with lost padding or URL-safe characters (and one that is not base64 at all), a missing signature header, and a general mismatch checklist; more are added one at a time
- `hookscope/samples.py` — a signed example delivery per provider, behind `POST /api/providers/<name>/test` and `python -m hookscope send`
- `hookscope/providers.py` — the provider registry: each provider's verifier, URL-signing, timestamp header and event-type location in one object; adding a provider means adding one entry
- `hookscope/store.py` — thin SQLite wrapper, indexed by receive time and source
- `hookscope/schemas.py` — request and response models behind the OpenAPI document
- `hookscope/config.py` — every `HOOKSCOPE_*` setting parsed and validated in one place
- `hookscope/auth.py` — optional Basic/Bearer password for everything except `/hooks/*`, `/healthz` and `/readyz`
- `hookscope/metrics.py` — Prometheus text exposition built from stored counts
- `hookscope/replay.py` — re-sends a stored event with its original headers
- `hookscope/rules.py` — forwarding rules: parsing, matching and sending
- `hookscope/slack.py` — turns an event into a Slack message for `"format": "slack"` rules
- `hookscope/transform.py` — JSONPath subset and `transform` mappings for forwarding rules
- `hookscope/main.py` — app factory (`create_app`) so tests inject a temp DB and secrets

The [durable forwarding decision](docs/durable-delivery.md) describes how forwarding works today and how a persistent queue would recover work after a process exit.

### Backup and restore

Run `hookscope backup --from-sqlite hookscope.db --to hookscope-backup.db` to take a
SQLite snapshot while HookScope is running. See the [backup and restore guide](docs/backup-restore.md)
for recovery steps and PostgreSQL backup commands.

### PostgreSQL persistence

The optional `hookscope[postgres]` extra provides a PostgreSQL pool and a `PostgresStore`
for event capture, forward attempt history, and the durable delivery queue. Event capture
and initial queue entries commit together, and a worker can record a claimed attempt only
while it holds the lease. PostgreSQL supports literal case-insensitive substring search of
captured bodies and headers, date filters, cursor pagination and retention with cascading
cleanup of delivery jobs and forward attempts. Automatic retention can protect events with
pending or leased jobs. Search treats NUL as a replacement character and preserves the
stored bytes for retrieval and replay.

Install with `pip install 'hookscope[postgres]'`, set `HOOKSCOPE_DATABASE_URL` in the
server environment, and start `hookscope serve`. The URL accepts `postgresql://`
and `postgres://` schemes. Supply credentials through your deployment's secret
store, and configure TLS in the connection URL as required by your database.

Startup connects, applies migrations to the `hookscope` schema, and checks that the
database is writable before accepting requests. Use a database role that can create
and migrate the schema and read and write its tables. `/readyz` continues to check
writability after startup. The server exits on startup failure, and does not fall back
to SQLite. `hookscope config` masks the URL and `hookscope serve --check` only checks
configuration syntax. Existing SQLite data stays in its file when the server switches
backends. ASGI hosts must enable lifespan events for PostgreSQL.


See the [storage performance comparison](docs/storage-performance.md) for measured
SQLite and PostgreSQL read latency and write throughput with 200,000 events.

## Running tests

```bash
ruff check . && pytest -q
```

The storage contract runs against SQLite by default. CI also runs the same assertions
against PostgreSQL 16. To run that check locally, install `hookscope[postgres]` and
set `HOOKSCOPE_TEST_POSTGRES_URL` to a dedicated test server using a role that can
create databases. The tests create and drop a separate database for each case.

```bash
python -m pytest -q tests/test_storage_contract.py -k postgres
```

## License

MIT
