"""FastAPI application: webhook receiver, JSON API and dashboard."""

from __future__ import annotations

import base64
import json
import logging
import math
import re
import time
from collections.abc import Callable
from contextlib import ExitStack, asynccontextmanager
from pathlib import Path
from threading import Event, Lock, RLock, Thread
from typing import Annotated
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx
from fastapi import BackgroundTasks, Body, FastAPI, Query, Request
from fastapi import Path as PathParam
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.routing import APIRoute
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.routing import Match

from . import __version__, auth, errors, logs, metrics, request_id
from .circuit import CircuitBreaker
from .config import Settings
from .curl import build_curl, redacted_headers
from .dashboard_session import COOKIE_NAME, SESSION_MAX_AGE_SECONDS, DashboardSessions
from .diagnostics import Delivery, diagnose
from .errors import ApiError
from .limits import ForwardLimits
from .postgres import PostgresDependencyError, PostgresStore, postgres_pool
from .providers import PROVIDERS, delivery_id, verify
from .replay import FORWARD_SIGNATURE_HEADER, InvalidTargetError, ReplayResult, replay_event
from .retention import Purger, RetentionPolicy
from .rules import (
    ForwardRule,
    InvalidRuleError,
    RetryPolicy,
    deliver,
    event_type,
    forward_attempts,
    forward_request,
    is_dead_letter,
    is_retryable,
    load_rules,
    matching_rules,
    parse_rules,
    status_is_retryable,
)
from .samples import SampleError, build_sample
from .schemas import (
    CurlOut,
    DeadLetterOut,
    EventOut,
    ForwardOut,
    HealthOut,
    ProviderOut,
    PurgeOut,
    PurgeRequest,
    ReadyOut,
    ReceiveOut,
    ReplayOut,
    ReplayRequest,
    ResendOut,
    RuleChangeOut,
    RuleDeleteOut,
    RuleOut,
    RulePreviewOut,
    RulePreviewRequest,
    RuleTransferOut,
    SlackChallengeOut,
    TransformPreviewOut,
    TransformPreviewRequest,
    error_responses,
)
from .storage import EventRecord, RuleDefinition, Storage
from .store import EventStore
from .transform import InvalidTransformError, apply_transform, validate_mapping

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
# Keep mapping keys in rule order: the output document follows the order of its transform.
TEMPLATES.env.policies["json.dumps_kwargs"] = {"sort_keys": False}
log = logging.getLogger("hookscope")

# Provider names are short lowercase words; anything else is refused before it can reach a log line.
SOURCE_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,31}")
# SQLite integers are 64-bit: a larger id in a query would raise inside the driver and become a 500.
MAX_ID = 2**63 - 1
EventId = Annotated[int, PathParam(ge=1, le=MAX_ID, description="The event's id.")]
PageSize = Annotated[int, Query(ge=1, description="How many to return (at most 500).")]
BeforeId = Annotated[int | None, Query(ge=0, le=MAX_ID, description="Only events with a smaller id.")]
SearchText = Annotated[str | None, Query(max_length=200, description="Text to find in bodies and headers.")]
ShortText = Annotated[str | None, Query(max_length=64)]


def unknown_source(source: str) -> ApiError:
    # repr() keeps control characters from reaching the message or a log; clip a huge one.
    return ApiError(404, "unknown_source", f"unknown source {source[:40]!r}. Supported: {sorted(PROVIDERS)}")


def header_problem(request: Request, max_headers: int, max_bytes: int) -> str | None:
    """Why this request's headers are too big, or None. Counts name, value and separators."""
    raw = request.scope["headers"]
    if len(raw) > max_headers:
        return f"too many headers: {len(raw)} (the limit is {max_headers})"
    size = sum(len(name) + len(value) + 4 for name, value in raw)
    if size > max_bytes:
        return f"headers are {size} bytes (the limit is {max_bytes})"
    return None
REPLAY_TIMEOUT_SECONDS = 10.0
DELIVERY_LEASE_SECONDS = 300
DELIVERY_POLL_SECONDS = 0.25
DASHBOARD_PAGE_SIZE = 100

API_DESCRIPTION = (
    "Receives webhooks from GitHub, Stripe, Shopify, Slack, Twilio, Svix-style senders and "
    "generic HMAC senders; verifies their signatures; stores every delivery; and forwards, "
    "retries and replays them. `/hooks/*`, `/healthz` and `/readyz` are always public. When "
    "`HOOKSCOPE_ADMIN_PASSWORD` is set, protected routes require credentials. Browsers can use "
    "`/login`. Scripts can use HTTP Basic or `Authorization: Bearer <password>` or a scoped token."
)
OPENAPI_TAGS = [
    {"name": "webhooks", "description": "Where providers send events. Authenticated by signature."},
    {"name": "events", "description": "Browse, search and delete stored deliveries."},
    {"name": "forwarding", "description": "Rules, forward attempts, dead letters, replay and transforms."},
    {"name": "system", "description": "Health and Prometheus metrics."},
    {"name": "dashboard", "description": "The HTML dashboard."},
]


class BodyTooLargeError(Exception):
    pass


async def read_body_limited(request: Request, limit: int) -> bytes:
    """The request body, refusing early when it is larger than ``limit`` bytes.

    A declared Content-Length is checked before reading anything; chunked bodies without one
    are counted as they stream in, so a client cannot make the server buffer more than the
    limit by lying about (or omitting) the length.
    """
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise BodyTooLargeError
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise BodyTooLargeError
        chunks.append(chunk)
    return b"".join(chunks)


def create_app(
    store: Storage | None = None,
    secrets: dict[str, str] | None = None,
    http_client: httpx.Client | None = None,
    rules: list[ForwardRule] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    retention: RetentionPolicy | None = None,
    admin_password: str | None = None,
    max_body_bytes: int | None = None,
    max_headers: int | None = None,
    max_header_bytes: int | None = None,
) -> FastAPI:
    # Explicit arguments (used by tests and embedding) win over the environment.
    settings = Settings.from_env()
    password = settings.admin_password if admin_password is None else admin_password or None
    read_password = settings.dashboard_read_password
    if read_password and (not password or read_password == password):
        raise ValueError("HOOKSCOPE_DASHBOARD_READ_PASSWORD requires a different admin password")
    sessions = DashboardSessions(settings.session_secret, password, read_password) if password else None
    logs.configure(settings.log_format, settings.log_level)
    database_url = settings.database_url if store is None else None
    if store is None and database_url is None:
        sqlite_store = EventStore(
            settings.db_path,
            journal_mode=settings.db_journal_mode,
            busy_timeout_ms=settings.db_busy_timeout_ms,
        )
        if sqlite_store.journal_mode != settings.db_journal_mode:  # e.g. WAL on a network filesystem
            log.warning(
                "journal mode not applied",
                extra={"wanted": settings.db_journal_mode, "actual": sqlite_store.journal_mode},
            )
        store = sqlite_store
    secrets = settings.secrets if secrets is None else secrets
    http_client = http_client or httpx.Client(timeout=REPLAY_TIMEOUT_SECONDS)
    explicit_rules = rules is not None
    file_rules = [] if explicit_rules else load_rules(settings.rules_path)
    file_rule_names = {rule.name for rule in file_rules}

    def initial_rules(backend: Storage) -> list[ForwardRule]:
        return file_rules + [
            rule for rule in load_rules(None, backend.stored_rules()) if rule.name not in file_rule_names
        ]

    if rules is None:
        rules = initial_rules(store) if store is not None else file_rules
    circuit = CircuitBreaker(clock, status_is_retryable)
    limits = ForwardLimits(clock)
    rule_lock = RLock()
    inline_delivery_lock = Lock()
    retention_policy = settings.retention if retention is None else retention
    purger: Purger
    if store is not None:
        purger = Purger(store, retention_policy, clock)

    def initialize_postgres(resources: ExitStack, url: str) -> Storage:
        try:
            backend = PostgresStore(resources.enter_context(postgres_pool(url)))
            backend.check_writable()
            return backend
        except PostgresDependencyError:
            raise
        except Exception as exc:
            raise RuntimeError(
                f"PostgreSQL startup failed ({type(exc).__name__}). "
                "Check HOOKSCOPE_DATABASE_URL, database write permissions, and schema compatibility."
            ) from None

    def run_claimed_deliveries(event_id: int | None = None, *, stop: Event | None = None) -> bool:
        token = uuid4().hex
        inline = event_id is not None
        max_age_seconds = settings.delivery_max_age_seconds
        jobs = store.claim_deliveries(
            token, time.time(), DELIVERY_LEASE_SECONDS, event_id, max_age_seconds=max_age_seconds
        )
        if not jobs:
            return False
        event_id = jobs[0]["event_id"]
        event = store.get(event_id)
        if event is None:
            return True  # A manual purge removed the event and its jobs.

        rule_list = []
        claims = {}
        for job in jobs:
            try:
                snapshot = job["rule_definition"]
                if snapshot is None:
                    raise ValueError("delivery has no rule snapshot")
                definition = json.loads(snapshot)
                definition["retry"] = RetryPolicy(**definition["retry"])
                rule = ForwardRule(**definition)
                if not rule.enabled or job["attempt"] >= rule.retry.attempts:
                    raise ValueError("delivery has no attempts remaining")
            except (TypeError, ValueError, KeyError):
                store.expire_delivery(job["id"], token, "invalid_rule_snapshot")
                log.warning("delivery has no usable rule snapshot", extra={"delivery_id": job["id"]})
                continue
            rule_list.append(rule)
            claims[id(rule)] = job

        def renew() -> bool:
            return store.renew_deliveries(token, DELIVERY_LEASE_SECONDS)

        def expired(rule: ForwardRule) -> bool:
            job = claims[id(rule)]
            if time.time() - job["enqueued_at"] < max_age_seconds:
                return False
            store.expire_delivery(job["id"], token, "max_age_exceeded")
            return True

        def wait_for_retry(delay: float) -> None:
            if store.renew_deliveries(token, DELIVERY_LEASE_SECONDS + math.ceil(delay)):
                sleep(delay)

        def record(rule: ForwardRule, attempt: int, result: ReplayResult, delay: float | None = None) -> None:
            next_attempt_at = None if delay is None else time.time() + delay
            log.log(
                logging.INFO if result.ok else logging.WARNING,
                "forward attempt",
                extra={
                    "event_id": event_id,
                    "rule": rule.name,
                    "attempt": attempt,
                    "status_code": result.status_code,
                    "elapsed_ms": result.elapsed_ms,
                    "error": result.error or None,
                },
            )
            # Keep the job and the attempt history consistent across process exits.
            if result.ok:
                state = "completed"
            elif attempt >= rule.retry.attempts or not is_retryable(result):
                state = "dead_letter"
            else:
                state = "leased" if inline else "pending"
            store.add_forward(
                event_id,
                rule.name,
                rule.target_url,
                result.status_code,
                result.elapsed_ms,
                result.error,
                attempt,
                delivery_state=state,
                delivery_claim=(claims[id(rule)]["id"], token),
                delivery_next_attempt_at=next_attempt_at,
            )

        if inline:
            # Preserve synchronous background delivery for ASGI hosts without lifespan.
            deliver(
                event,
                rule_list,
                http_client,
                record,
                wait_for_retry,
                clock,
                circuit=circuit,
                limits=limits,
                first_attempt=lambda rule: claims[id(rule)]["attempt"] + 1,
                can_attempt=renew,
                skip_attempt=expired,
            )
        else:
            for rule in rule_list:
                if not renew():
                    break
                if stop is not None and stop.is_set():
                    store.release_deliveries(token)
                    break
                if expired(rule):
                    continue
                attempt, result, delay = next(
                    forward_attempts(
                        event,
                        rule,
                        http_client,
                        circuit=circuit,
                        limits=limits,
                        first_attempt=claims[id(rule)]["attempt"] + 1,
                    )
                )
                record(rule, attempt, result, delay)
        return True

    def run_inline_deliveries(event_id: int) -> None:
        # Without a lifespan worker, keep the same per-app bound on active jobs.
        with inline_delivery_lock:
            while run_claimed_deliveries(event_id):
                pass

    def work(stop: Event) -> None:
        while not stop.is_set():
            try:
                if run_claimed_deliveries(stop=stop):
                    continue
            except Exception as exc:
                # The lease expires if this worker cannot finish. Avoid logging rule contents.
                log.error("delivery worker error", extra={"error_type": type(exc).__name__})
            stop.wait(DELIVERY_POLL_SECONDS)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal store, purger, rules
        resources = ExitStack()
        try:
            if database_url is not None:
                store = await run_in_threadpool(initialize_postgres, resources, database_url)
                if not explicit_rules:
                    rules = await run_in_threadpool(initial_rules, store)
                purger = Purger(store, retention_policy, clock)
            stop = Event()
            worker = Thread(target=work, args=(stop,), name="hookscope-deliveries")
            worker.start()
            app.state.delivery_worker_running = True
            try:
                yield
            finally:
                stop.set()
                await run_in_threadpool(worker.join)
                app.state.delivery_worker_running = False
        finally:
            await run_in_threadpool(resources.close)

    def decorate_events(events: list[dict]) -> None:
        """Add what the event templates show: pretty body and the forward attempts."""
        forwards = store.forwards_by_event([event["id"] for event in events])
        snapshot = rules
        for event in events:
            selected = {rule.name for rule in matching_rules(event, snapshot)}
            event["rule_preview"] = [
                {"name": rule.name, "matches": rule.name in selected, "where": list(rule.where)}
                for rule in snapshot
            ]
            event["pretty_body"] = _pretty(event["body"])
            event["forwards"] = forwards[event["id"]]
            event["forwards_failed"] = sum(1 for f in event["forwards"] if not _forward_ok(f))

    def dead_letters(limit: int | None = None) -> list[dict]:
        by_name = {rule.name: rule for rule in rules}
        dead = []
        for forward in store.dead_letter_candidates():
            rule = by_name.get(forward["rule"])
            state = forward.pop("delivery_state")
            attempt = forward.pop("delivery_attempt")
            if state is None:
                # Events recorded before the queue existed have only attempt history.
                failed = is_dead_letter(forward, rule)
            elif forward["attempt"] > attempt:
                # Older synchronous resends appended history without updating the terminal job.
                failed = not _forward_ok(forward)
            else:
                failed = state == "dead_letter"
            if failed:
                dead.append({**forward, "resendable": rule is not None and rule.enabled})
        return dead[:limit]

    body_limit = settings.max_body_bytes if max_body_bytes is None else max_body_bytes

    app = FastAPI(
        title="HookScope",
        version=__version__,
        description=API_DESCRIPTION,
        openapi_tags=OPENAPI_TAGS,
        lifespan=lifespan,
    )
    errors.install(app)
    header_limit = (
        settings.max_headers if max_headers is None else max_headers,
        settings.max_header_bytes if max_header_bytes is None else max_header_bytes,
    )

    def same_origin(request: Request) -> bool:
        return request.headers.get("origin") == f"{request.url.scheme}://{request.url.netloc}"

    @app.middleware("http")
    async def authenticate(request: Request, call_next):
        path = request.url.path
        if auth.is_public(path) or path == "/login":
            return await call_next(request)

        authorization = request.headers.get("authorization")
        if password and auth.is_authorized(authorization, password):
            return await call_next(request)

        role = sessions.role(request.cookies.get(COOKIE_NAME)) if sessions and authorization is None else None
        if role is not None:
            if request.method not in {"GET", "HEAD", "OPTIONS"} and not same_origin(request):
                return errors.error_response(request, 403, "origin_required", "Same-origin request required")
            request.state.dashboard_session = True
            if role == "admin":
                return await call_next(request)

        dashboard_read_only = role == "read" or bool(
            read_password and auth.is_authorized(authorization, read_password)
        )
        token = auth.api_token_from_header(authorization)
        active = None
        if token and not dashboard_read_only:
            active = await run_in_threadpool(store.active_api_token, token)
        if dashboard_read_only or active is not None:
            # Use the same route and method matching as the router. Routes without a scope
            # or an explicit dashboard read marker grant neither credential access.
            access = {}
            for route in app.router.routes:
                match, _ = route.matches(request.scope)
                if match == Match.FULL:
                    if isinstance(route, APIRoute):
                        access = route.openapi_extra or {}
                    break
            required = access.get(auth.SCOPE_EXTENSION)
            allowed = False
            if dashboard_read_only:
                allowed = access.get(auth.DASHBOARD_READ_EXTENSION) or auth.scope_allows("read", required)
                request.state.dashboard_read_only = True
            elif active is not None:
                allowed = auth.scope_allows(active.scope, required)
                request.state.api_token_id = active.token_id
            if not allowed:
                return errors.error_response(
                    request, 403, "insufficient_scope",
                    "Read-only dashboard access does not allow this operation"
                    if dashboard_read_only else "API token does not allow this operation",
                )
            return await call_next(request)
        if token is None and not password:
            return await call_next(request)

        if (
            sessions and authorization is None and request.method == "GET"
            and (path in {"/", "/rules"} or path.startswith("/events/"))
            and "text/html" in request.headers.get("accept", "")
        ):
            return RedirectResponse("/login", status_code=303, headers={"Cache-Control": "no-store"})

        return errors.error_response(
            request,
            401,
            "authentication_required",
            "authentication required",
            headers={"WWW-Authenticate": 'Basic realm="HookScope", charset="UTF-8"'},
        )

    def login_page(request: Request, *, error: str = "", status_code: int = 200) -> HTMLResponse:
        return TEMPLATES.TemplateResponse(
            request, "login.html", {"error": error}, status_code=status_code,
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/login", include_in_schema=False)
    def show_login(request: Request) -> HTMLResponse:
        if sessions is None:
            raise ApiError(404, "login_disabled", "dashboard login is disabled")
        return login_page(request)

    @app.post("/login", include_in_schema=False)
    async def sign_in(request: Request) -> Response:
        if sessions is None:
            raise ApiError(404, "login_disabled", "dashboard login is disabled")
        if not same_origin(request):
            return login_page(request, error="Open the sign-in page and try again.", status_code=403)
        if request.headers.get("content-type", "").split(";", 1)[0] != "application/x-www-form-urlencoded":
            return login_page(request, error="Unsupported sign-in form.", status_code=415)
        try:
            body = await read_body_limited(request, 16384)
            fields = parse_qs(body.decode(), max_num_fields=4, encoding="utf-8", errors="strict")
        except (BodyTooLargeError, ValueError):
            return login_page(request, error="Invalid sign-in form.", status_code=400)
        supplied = fields.get("password", [""])[0]
        role = auth.password_role(supplied, password, read_password)
        if role is None:
            return login_page(request, error="Incorrect password.", status_code=401)
        response = RedirectResponse("/", status_code=303, headers={"Cache-Control": "no-store"})
        response.set_cookie(
            COOKIE_NAME, sessions.issue(role), max_age=SESSION_MAX_AGE_SECONDS,
            httponly=True, secure=request.url.scheme == "https", samesite="lax",
        )
        return response

    @app.middleware("http")
    async def assign_request_id(request: Request, call_next):
        # Registered after authentication, so it wraps it: even a 401 carries the id.
        rid = request_id.accept_or_generate(request.headers.get(request_id.HEADER))
        request.state.request_id = rid
        token = logs.current_request_id.set(rid)
        started = time.monotonic()
        try:
            response = await call_next(request)
            response.headers[request_id.HEADER] = rid
            # Health checks run every few seconds; they stay out of the INFO log.
            level = logging.DEBUG if request.url.path in ("/healthz", "/readyz") else logging.INFO
            log.log(
                level,
                "request",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "duration_ms": round((time.monotonic() - started) * 1000, 1),
                },
            )
            return response
        finally:
            logs.current_request_id.reset(token)

    @app.get(
        "/healthz",
        tags=["system"],
        summary="Liveness check",
        response_model=HealthOut,
    )
    def healthz() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get(
        "/readyz",
        tags=["system"],
        summary="Readiness check",
        response_model=ReadyOut,
        responses={503: {"model": ReadyOut, "description": "Not ready: do not route traffic here."}},
    )
    def readyz() -> JSONResponse:
        """Whether this instance can do its job: today, whether the database accepts writes.

        `/healthz` only says the process is up and costs nothing, so use it for liveness; use this
        one to decide whether to route traffic here.
        """
        started = time.monotonic()
        error = None
        try:
            store.check_writable()
        except Exception as exc:  # any failure means "not ready", whatever its type
            error = f"{type(exc).__name__}: {exc}"
        check = {"ok": error is None, "latency_ms": round((time.monotonic() - started) * 1000, 1)}
        if error:
            check["error"] = error
            log.warning("not ready", extra={"check": "database", "error": error})
        body = {
            "status": "ready" if error is None else "not_ready",
            "version": __version__,
            "checks": {"database": check},
        }
        return JSONResponse(body, status_code=200 if error is None else 503)

    def ingest(
        source: str,
        body: bytes,
        headers: dict[str, str],
        url: str,
        rid: str,
        background: BackgroundTasks,
    ) -> JSONResponse:
        """Verify, store and forward one delivery; shared by the real endpoint and the provider test."""
        result = verify(source, body, headers, secrets.get(source), url=url)
        diagnosis = diagnose(Delivery(source, body, headers, secrets.get(source), url, result))
        provider_delivery_id = delivery_id(source, headers, body)
        challenge = _slack_challenge(source, body) if not result.rejected else None
        to_forward: list[ForwardRule] = []
        rule_snapshot = rules

        def select_deliveries(event: EventRecord) -> list[RuleDefinition]:
            to_forward.extend(matching_rules(event, rule_snapshot))
            return [rule.to_dict() for rule in to_forward]

        event_id = store.add(
            source=source,
            headers=headers,
            body=body.decode("utf-8", errors="replace"),
            raw_body=body,
            verification=result.status,
            reason=result.reason,
            request_id=rid,
            diagnosis=diagnosis.to_dict() if diagnosis else None,
            delivery_id=provider_delivery_id,
            select_deliveries=select_deliveries if challenge is None else None,
        )
        log.log(
            logging.WARNING if result.rejected else logging.INFO,
            "event received",
            extra={
                "event_id": event_id,
                "source": source,
                "verification": result.status,
                "reason": result.reason or None,
                "cause": diagnosis.cause if diagnosis else None,
                "delivery_id": provider_delivery_id,
                "bytes": len(body),
            },
        )
        if challenge is not None:
            # Slack's endpoint verification handshake: echo the challenge, never forward it.
            return JSONResponse({"challenge": challenge}, status_code=200)
        # ASGI hosts without lifespan support can still claim and process this event after responding.
        if to_forward and not getattr(app.state, "delivery_worker_running", False):
            background.add_task(run_inline_deliveries, event_id)
        # Retention protects queued events even when their forwards have yet to run.
        background.add_task(purger.maybe_run)
        # Rejected events are still stored so they can be debugged in the UI.
        status_code = 401 if result.rejected else 202
        return JSONResponse(
            {
                "id": event_id,
                "verification": result.status,
                "reason": result.reason,
                "forwarded_to": [rule.name for rule in to_forward],
                "diagnosis": diagnosis.to_dict() if diagnosis else None,
            },
            status_code=status_code,
            background=background,
        )

    @app.post(
        "/hooks/{source}",
        tags=["webhooks"],
        summary="Receive a webhook",
        status_code=202,
        # Rejected deliveries (bad signature) answer 401 with the same body, and are still stored.
        responses={
            202: {"model": ReceiveOut},
            200: {"model": SlackChallengeOut, "description": "Slack `url_verification` handshake."},
            401: {"model": ReceiveOut, "description": "Signature check failed; the event is stored anyway."},
            **error_responses(404, 413),
        },
    )
    async def receive(source: str, request: Request, background: BackgroundTasks) -> JSONResponse:
        if not SOURCE_PATTERN.fullmatch(source) or source not in PROVIDERS:
            raise unknown_source(source)
        if (problem := header_problem(request, *header_limit)) is not None:
            raise ApiError(431, "headers_too_large", problem)

        try:
            body = await read_body_limited(request, body_limit)
        except BodyTooLargeError:
            raise ApiError(
                413, "payload_too_large", f"request body exceeds the {body_limit} byte limit"
            ) from None
        return ingest(
            source, body, dict(request.headers), str(request.url), request.state.request_id, background
        )

    @app.get(
        "/api/providers",
        openapi_extra={auth.SCOPE_EXTENSION: "read"},
        tags=["webhooks"],
        summary="List supported providers",
        response_model=list[ProviderOut],
    )
    def list_providers() -> list[dict]:
        return [
            {
                "name": provider.name,
                "path": f"/hooks/{provider.name}",
                "secret_env": f"HOOKSCOPE_SECRET_{provider.name.upper()}",
                "secret_configured": provider.name in secrets,
                "url_signed": provider.url_signed,
                "timestamp_header": provider.timestamp_header,
                "event_type_from": provider.event_type_from,
                "delivery_id_from": provider.delivery_id_from,
            }
            for provider in PROVIDERS.values()
        ]

    @app.post(
        "/api/providers/{name}/test",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["webhooks"],
        summary="Send a signed test event",
        status_code=202,
        responses={202: {"model": ReceiveOut}, **error_responses(404, 409)},
    )
    def send_test(name: str, request: Request, background: BackgroundTasks) -> JSONResponse:
        """Deliver a sample signed with the provider's configured secret, through the normal pipeline.

        The event is verified, stored and forwarded like a real one, so rules and the dashboard can be
        tried without waiting for the provider. The signature never leaves the server.
        """
        if name not in PROVIDERS:
            raise unknown_source(name)
        secret = secrets.get(name)
        if not secret:
            raise ApiError(
                409,
                "secret_not_configured",
                f"set HOOKSCOPE_SECRET_{name.upper()} first: a test event is signed with it",
            )
        url = f"{str(request.base_url).rstrip('/')}/hooks/{name}"
        try:
            sample = build_sample(name, secret, url=url)
        except SampleError as exc:
            raise ApiError(409, "sample_unavailable", str(exc)) from None
        headers = {key.lower(): value for key, value in sample.headers.items()}
        return ingest(name, sample.body, headers, url, request.state.request_id, background)

    @app.get(
        "/metrics",
        openapi_extra={auth.SCOPE_EXTENSION: "read"},
        tags=["system"],
        summary="Prometheus metrics",
    )
    def prometheus_metrics() -> Response:
        snapshot = rules
        states = circuit.snapshot(rule.target_url for rule in snapshot)
        body = metrics.render(
            store,
            sources=PROVIDERS,
            dead_letters=len(dead_letters()),
            circuit_states={rule.name: states[rule.target_url] for rule in snapshot},
        )
        return Response(body, media_type=metrics.CONTENT_TYPE)

    @app.get(
        "/api/events",
        openapi_extra={auth.SCOPE_EXTENSION: "read"},
        tags=["events"],
        summary="List and search events",
        response_model=list[EventOut],
        responses={
            200: {
                "headers": {
                    "X-Next-Cursor": {
                        "description": "Set when more events match; use it as `before_id` for the next page.",
                        "schema": {"type": "integer"},
                    }
                }
            },
            **error_responses(422),
        },
    )
    def list_events(
        response: Response,
        limit: PageSize = 50,
        source: ShortText = None,
        q: SearchText = None,
        since: ShortText = None,
        until: ShortText = None,
        verification: ShortText = None,
        before_id: BeforeId = None,
    ) -> list[dict]:
        """Newest first. When more events match, `X-Next-Cursor` holds the `before_id` for the next page."""
        limit = min(limit, 500)
        try:
            # One extra row tells us whether another page exists without a second query.
            events = store.list(
                limit=limit + 1 if limit >= 1 else limit,
                source=source,
                q=q,
                since=since,
                until=until,
                verification=verification,
                before_id=before_id,
            )
        except ValueError as exc:
            raise ApiError(422, "invalid_date", f"since/until must be ISO dates or datetimes: {exc}") from exc
        if limit >= 1 and len(events) > limit:
            events = events[:limit]
            response.headers["X-Next-Cursor"] = str(events[-1]["id"])
        return events

    @app.get(
        "/api/events/{event_id}",
        openapi_extra={auth.SCOPE_EXTENSION: "read"},
        tags=["events"],
        summary="Get one event",
        response_model=EventOut,
        responses=error_responses(404),
    )
    def get_event(event_id: EventId) -> dict:
        event = store.get(event_id)
        if event is None:
            raise ApiError(404, "event_not_found", "event not found")
        return event

    @app.get(
        "/api/events/{event_id}/curl",
        openapi_extra={auth.SCOPE_EXTENSION: "read"},
        tags=["events"],
        summary="Rebuild an event as a curl command",
        response_model=CurlOut,
        responses=error_responses(404),
    )
    def event_as_curl(event_id: EventId, request: Request) -> dict:
        """The stored headers and exact body, aimed at this server's `/hooks/<source>`."""
        event = store.get(event_id)
        if event is None:
            raise ApiError(404, "event_not_found", "event not found")
        return {
            "command": build_curl(event, str(request.base_url)),
            "omitted_headers": redacted_headers(event),
        }

    @app.get(
        "/api/events/{event_id}/forwards",
        openapi_extra={auth.SCOPE_EXTENSION: "read"},
        tags=["forwarding"],
        summary="List an event's forward attempts",
        response_model=list[ForwardOut],
        responses=error_responses(404),
    )
    def list_forwards(event_id: EventId) -> list[dict]:
        if store.get(event_id) is None:
            raise ApiError(404, "event_not_found", "event not found")
        return store.list_forwards(event_id)

    @app.get(
        "/api/dead-letters",
        openapi_extra={auth.SCOPE_EXTENSION: "read"},
        tags=["forwarding"],
        summary="List dead letters",
        response_model=list[DeadLetterOut],
    )
    def list_dead_letters(limit: PageSize = 100) -> list[dict]:
        """Forwards whose latest attempt failed for good (retries exhausted or a permanent error)."""
        return dead_letters(min(limit, 500))

    @app.post(
        "/api/events/{event_id}/forwards/{rule_name}/resend",
        openapi_extra={auth.SCOPE_EXTENSION: "replay"},
        tags=["forwarding"],
        summary="Queue a re-send of a forward",
        status_code=202,
        response_model=ResendOut,
        responses=error_responses(404, 409),
    )
    def resend_forward(event_id: EventId, rule_name: str, background: BackgroundTasks) -> dict:
        if store.get(event_id) is None:
            raise ApiError(404, "event_not_found", "event not found")
        rule = next((r for r in rules if r.name == rule_name), None)
        if rule is None:
            raise ApiError(404, "rule_not_found", f"unknown rule '{rule_name}'")
        if not rule.enabled:
            raise ApiError(409, "rule_disabled", "enable the rule before re-sending a forward")
        delivery = store.enqueue_resend(event_id, rule.to_dict(), time.time())
        if delivery == "event_not_found":
            raise ApiError(404, "event_not_found", "event not found")
        if delivery == "delivery_in_progress":
            raise ApiError(409, "delivery_in_progress", "a delivery is already queued or in progress")
        if delivery == "forward_not_found":
            raise ApiError(
                404, "forward_not_found", f"event {event_id} was never forwarded by rule '{rule_name}'"
            )
        if not getattr(app.state, "delivery_worker_running", False):
            background.add_task(run_inline_deliveries, event_id)
        return {"delivery_id": delivery, "event_id": event_id, "rule": rule.name, "state": "queued"}

    @app.get(
        "/api/rules",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["forwarding"],
        summary="List forwarding rules",
        response_model=list[RuleOut],
        response_model_exclude_unset=True,
    )
    def list_rules() -> list[dict]:
        return [rule.to_dict() for rule in rules]

    @app.get(
        "/api/rules/export",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["forwarding"],
        summary="Export effective forwarding rules as JSON",
        response_model=RuleTransferOut,
    )
    def export_rules(response: Response) -> dict:
        response.headers["Content-Disposition"] = 'attachment; filename="hookscope-rules.json"'
        response.headers["Cache-Control"] = "no-store"
        return {"rules": [rule.to_dict() for rule in rules]}

    @app.post(
        "/api/rules/import",
        tags=["forwarding"],
        summary="Import new stored rules atomically",
        response_model=RuleTransferOut,
        status_code=201,
        responses=error_responses(409, 413, 422),
        openapi_extra={auth.SCOPE_EXTENSION: "admin", "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {
                "type": "object", "required": ["rules"], "additionalProperties": False,
                "properties": {"rules": {
                    "type": "array", "minItems": 1, "maxItems": 100,
                    "items": {"$ref": "#/components/schemas/RuleOut"},
                }},
            }}},
        }},
    )
    async def import_rules(request: Request) -> dict:
        nonlocal rules
        if explicit_rules:
            raise ApiError(409, "rules_override", "rules are explicitly managed by the application")
        try:
            raw = await read_body_limited(request, min(body_limit, 1024 * 1024))
        except BodyTooLargeError as exc:
            raise ApiError(413, "payload_too_large", "rule import exceeds the byte limit") from exc

        def unique_object(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate JSON object key")
                result[key] = value
            return result

        def invalid_constant(value):
            raise ValueError("non-finite JSON numbers are not supported")

        try:
            payload = json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
            if not isinstance(payload, dict) or set(payload) != {"rules"}:
                raise InvalidRuleError("expected an object containing only a rules list")
            definitions = payload["rules"]
            if not isinstance(definitions, list) or not 1 <= len(definitions) <= 100:
                raise InvalidRuleError("import requires from 1 to 100 rules")
            for definition in definitions:
                if (not isinstance(definition, dict)
                        or not isinstance(definition.get("name"), str)
                        or not definition["name"].strip()):
                    raise InvalidRuleError("each rule requires an explicit nonempty name")
            imported = parse_rules(definitions)
        except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
            raise ApiError(422, "invalid_rules", str(exc)) from exc
        with rule_lock:
            names = {rule.name for rule in imported}
            if names.intersection(rule.name for rule in rules):
                raise ApiError(409, "rule_exists", "an imported name already exists")
            if not store.import_rules(definitions, actor=rule_actor(request)):
                raise ApiError(409, "rule_exists", "an imported stored name already exists")
            rules = [*rules, *imported]
            return {"rules": [rule.to_dict() for rule in imported]}

    @app.post(
        "/api/rules",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["forwarding"],
        summary="Create a stored forwarding rule",
        status_code=201,
        response_model=RuleOut,
        response_model_exclude_unset=True,
        responses=error_responses(409, 422),
    )
    def create_rule(request: Request, payload: Annotated[dict, Body()]) -> dict:
        nonlocal rules
        with rule_lock:
            if explicit_rules:
                raise ApiError(409, "rules_override", "rules are explicitly managed by the application")
            if not isinstance(payload.get("name"), str) or not payload["name"].strip():
                raise ApiError(422, "invalid_rule", "an explicit nonempty rule name is required")
            try:
                rule = parse_rules([payload])[0]
            except (InvalidRuleError, TypeError) as exc:
                raise ApiError(422, "invalid_rule", str(exc)) from exc
            if any(existing.name == rule.name for existing in rules):
                raise ApiError(409, "rule_exists", "a rule with this name already exists")
            if not store.save_rule(payload, overwrite=False, actor=rule_actor(request)):
                raise ApiError(409, "rule_exists", "a stored rule with this name already exists")
            # Replace the list so existing readers keep a consistent snapshot.
            rules = [*rules, rule]
            return rule.to_dict()

    def rule_actor(request: Request) -> str:
        token_id = getattr(request.state, "api_token_id", None)
        if token_id is not None:
            return f"api_token:{token_id}"
        if getattr(request.state, "dashboard_session", False):
            return "admin_session"
        # Basic usernames are not identities: any username authenticates today.
        if not password:
            return "anonymous"
        scheme = request.headers.get("authorization", "").partition(" ")[0].lower()
        return "admin_basic" if scheme == "basic" else "admin_bearer"

    @app.get(
        "/api/rule-history",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["forwarding"],
        summary="List committed rule changes",
        response_model=list[RuleChangeOut],
        responses={
            200: {"headers": {"X-Next-Cursor": {
                "description": "Use as before_id to read the next page of older changes.",
                "schema": {"type": "integer"},
            }}},
            **error_responses(422),
        },
    )
    def rule_history(
        response: Response,
        limit: PageSize = 50,
        name: str | None = None,
        before_id: BeforeId = None,
    ) -> list[dict]:
        limit = min(limit, 500)
        history = store.rule_history(name=name, limit=limit + 1, before_id=before_id)
        if len(history) > limit:
            history = history[:limit]
            response.headers["X-Next-Cursor"] = str(history[-1]["id"])
        return history

    def require_mutable_rule(name: str) -> None:
        if explicit_rules:
            raise ApiError(409, "rules_override", "rules are explicitly managed by the application")
        if name in file_rule_names:
            raise ApiError(409, "rule_read_only", "file rules cannot be changed through the API")

    @app.put(
        "/api/rules/{name:path}",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["forwarding"],
        summary="Replace a stored forwarding rule",
        response_model=RuleOut,
        response_model_exclude_unset=True,
        responses=error_responses(404, 409, 422),
    )
    def replace_rule(name: str, request: Request, payload: Annotated[dict, Body()]) -> dict:
        nonlocal rules
        with rule_lock:
            require_mutable_rule(name)
            if "name" in payload and payload["name"] != name:
                raise ApiError(422, "invalid_rule", "body name must match the rule path")
            definition = {**payload, "name": name}
            try:
                rule = parse_rules([definition])[0]
            except (InvalidRuleError, TypeError) as exc:
                raise ApiError(422, "invalid_rule", str(exc)) from exc
            if not store.replace_rule(definition, actor=rule_actor(request)):
                raise ApiError(404, "rule_not_found", "stored rule not found")
            # Persist first. In-flight forwards retain the old selected rule objects.
            rules = [rule if existing.name == name else existing for existing in rules]
            if not any(existing.name == name for existing in rules):
                rules = [*rules, rule]
            return rule.to_dict()

    @app.delete(
        "/api/rules/{name:path}",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["forwarding"],
        summary="Delete a stored forwarding rule",
        response_model=RuleDeleteOut,
        responses=error_responses(404, 409),
    )
    def delete_rule(name: str, request: Request) -> dict:
        nonlocal rules
        with rule_lock:
            require_mutable_rule(name)
            if not store.delete_rule(name, actor=rule_actor(request)):
                raise ApiError(404, "rule_not_found", "stored rule not found")
            rules = [rule for rule in rules if rule.name != name]
            return {"name": name, "deleted": True}

    @app.post(
        "/api/rule-validation",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["forwarding"],
        summary="Validate a rule without saving or sending",
        response_model=RuleOut,
        response_model_exclude_unset=True,
        responses=error_responses(404, 409, 422),
    )
    def validate_rule(payload: Annotated[dict, Body()], edit: str | None = None) -> dict:
        with rule_lock:
            if explicit_rules:
                raise ApiError(409, "rules_override", "rules are explicitly managed by the application")
            if not isinstance(payload.get("name"), str) or not payload["name"].strip():
                raise ApiError(422, "invalid_rule", "an explicit nonempty rule name is required")
            try:
                rule = parse_rules([payload])[0]
            except (InvalidRuleError, TypeError) as exc:
                raise ApiError(422, "invalid_rule", str(exc)) from exc
            if edit is not None:
                require_mutable_rule(edit)
                if rule.name != edit:
                    raise ApiError(422, "invalid_rule", "renaming is not supported")
                if not any(existing.name == edit for existing in rules):
                    raise ApiError(404, "rule_not_found", "stored rule not found")
            elif any(existing.name == rule.name for existing in rules):
                raise ApiError(409, "rule_exists", "a rule with this name already exists")
            return rule.to_dict()

    @app.post(
        "/api/purge",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["events"],
        summary="Delete events now",
        response_model=PurgeOut,
        responses=error_responses(400, 422),
    )
    def purge(payload: PurgeRequest | None = None) -> dict:
        """Delete events now: by the given rules, or by the configured retention policy."""
        if payload and (payload.older_than or payload.keep_last is not None):
            try:
                removed = store.purge(older_than=payload.older_than, keep_last=payload.keep_last)
            except ValueError as exc:
                raise ApiError(422, "invalid_purge", str(exc)) from exc
        elif purger.policy.enabled:
            removed = purger.run()
        else:
            raise ApiError(
                400,
                "no_retention_policy",
                "no retention policy configured; pass older_than and/or keep_last, or set "
                "HOOKSCOPE_RETENTION_DAYS / HOOKSCOPE_MAX_EVENTS",
            )
        return {"removed": removed, "remaining": store.count()}

    @app.post(
        "/api/events/{event_id}/replay",
        openapi_extra={auth.SCOPE_EXTENSION: "replay"},
        tags=["forwarding"],
        summary="Replay an event to a URL",
        responses={
            200: {"model": ReplayOut},
            502: {"model": ReplayOut, "description": "The target could not be reached."},
            **error_responses(404, 422),
        },
    )
    def replay(event_id: EventId, payload: ReplayRequest) -> JSONResponse:
        event = store.get(event_id)
        if event is None:
            raise ApiError(404, "event_not_found", "event not found")
        try:
            result = replay_event(event, payload.target_url, http_client)
        except InvalidTargetError as exc:
            raise ApiError(422, "invalid_target", str(exc)) from exc
        # 502 when the target could not be reached at all; otherwise pass the outcome through.
        return JSONResponse(result.to_dict(), status_code=502 if result.status_code is None else 200)

    @app.post(
        "/api/events/{event_id}/transform-preview",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["forwarding"],
        summary="Preview a transform",
        response_model=TransformPreviewOut,
        responses=error_responses(404, 422),
    )
    def preview_transform(event_id: EventId, payload: TransformPreviewRequest) -> dict:
        event = store.get(event_id)
        if event is None:
            raise ApiError(404, "event_not_found", "event not found")
        if (payload.rule is None) == (payload.transform is None):
            raise ApiError(
                422,
                "invalid_transform_request",
                "send exactly one of 'rule' (a rule name) or 'transform' (a mapping)",
            )
        rule = None
        mapping = payload.transform
        snapshot = rules
        if payload.rule is not None:
            rule = next((r for r in snapshot if r.name == payload.rule), None)
            if rule is None:
                raise ApiError(404, "rule_not_found", f"unknown rule '{payload.rule}'")
            if rule.transform is None:
                raise ApiError(422, "rule_has_no_transform", f"rule '{rule.name}' has no transform")
            mapping = rule.transform
        try:
            validate_mapping(mapping)
        except InvalidTransformError as exc:
            raise ApiError(422, "invalid_transform", str(exc)) from exc
        kind = event_type(event)
        return {
            "event_id": event_id,
            "event_type": kind,
            "rule": rule.name if rule else None,
            # Whether the rule would actually forward this event; null for an ad-hoc transform.
            "matches": rule in matching_rules(event, snapshot) if rule else None,
            "output": apply_transform(mapping, event, kind),
        }

    @app.post(
        "/api/events/{event_id}/rule-preview",
        openapi_extra={auth.SCOPE_EXTENSION: "admin"},
        tags=["forwarding"],
        summary="Inspect a rule's prepared request without sending",
        response_model=RulePreviewOut,
        responses=error_responses(404, 422),
    )
    def preview_rule(event_id: EventId, payload: RulePreviewRequest) -> dict:
        event = store.get(event_id)
        if event is None:
            raise ApiError(404, "event_not_found", "event not found")
        snapshot = rules
        rule = next((rule for rule in snapshot if rule.name == payload.rule), None)
        if rule is None:
            raise ApiError(404, "rule_not_found", "rule not found")
        try:
            prepared = forward_request(event, rule, http_client, preview=True)
        except (ValueError, UnicodeError, httpx.InvalidURL) as exc:
            raise ApiError(422, "invalid_rule_preview", "rule cannot be prepared as an HTTP request") from exc
        raw = prepared.content
        try:
            body_text = raw.decode("utf-8")
        except UnicodeDecodeError:
            body_text = None
        sensitive = {
            "authorization", "proxy-authorization", "cookie", "set-cookie", FORWARD_SIGNATURE_HEADER.lower(),
        }
        sensitive.update(name.lower() for name in rule.headers)
        hidden = [name for name in prepared.headers if name.lower() in sensitive]
        headers = [
            [name, "[redacted]" if name.lower() in sensitive else value]
            for name, value in prepared.headers.multi_items()
        ]
        url = urlsplit(str(prepared.url))
        safe_url = url._replace(netloc=url.netloc.rsplit("@", 1)[-1]).geturl()
        return {
            "event_id": event_id, "rule": rule.name, "matches": rule in matching_rules(event, snapshot),
            "event_type": event_type(event),
            "request": {
                "method": prepared.method, "url": safe_url, "headers": headers,
                "redacted_headers": hidden, "body_text": body_text,
                "body_base64": base64.b64encode(raw).decode("ascii"), "body_bytes": len(raw),
            },
        }

    @app.get(
        "/rules",
        tags=["dashboard"],
        summary="Forwarding rules dashboard",
        response_class=HTMLResponse,
    )
    def rules_page(request: Request, edit: str | None = None) -> HTMLResponse:
        # A single reference keeps the rendered page consistent during API updates.
        snapshot = rules
        states = circuit.snapshot(rule.target_url for rule in snapshot)
        entries = [
            {
                "definition": rule.to_dict(),
                "enabled": rule.enabled,
                "circuit_state": states[rule.target_url],
                "management": (
                    "application" if explicit_rules else "file" if rule.name in file_rule_names else "stored"
                ),
            }
            for rule in snapshot
        ]
        selected = next((rule for rule in snapshot if rule.name == edit), None)
        if edit is not None:
            require_mutable_rule(edit)
            if selected is None:
                raise ApiError(404, "rule_not_found", "stored rule not found")
        definition = selected.to_dict() if selected else {
            "name": "new-rule", "target_url": "https://example.com/webhooks",
            "source": None, "event_types": [], "format": "raw", "enabled": True,
            "priority": 0, "stop": False,
            "where": [], "transform": None,
            "retry": {"attempts": 1, "backoff_seconds": 1, "max_backoff_seconds": 60},
        }
        return TEMPLATES.TemplateResponse(
            request,
            "rules.html",
            {"rule_entries": entries, "transform_rules": {}, "can_create": not explicit_rules,
             "editing": edit, "editor_definition": definition},
        )

    @app.get(
        "/",
        tags=["dashboard"],
        summary="Dashboard",
        openapi_extra={auth.DASHBOARD_READ_EXTENSION: True},
        response_class=HTMLResponse,
    )
    def dashboard(
        request: Request,
        source: ShortText = None,
        q: SearchText = None,
        since: ShortText = None,
        until: ShortText = None,
        verification: ShortText = None,
        before_id: BeforeId = None,
        duplicates_only: bool = False,
    ) -> HTMLResponse:
        # Empty form fields arrive as "", which means "no filter".
        filters = {"q": q or None, "since": since or None, "until": until or None,
                   "verification": verification or None}
        filter_error = ""
        older_id = None
        try:
            # One extra row says whether an older page exists.
            events = store.list(
                limit=DASHBOARD_PAGE_SIZE + 1,
                source=source,
                before_id=before_id,
                duplicates_only=duplicates_only,
                **filters,
            )
            if len(events) > DASHBOARD_PAGE_SIZE:
                events = events[:DASHBOARD_PAGE_SIZE]
                older_id = events[-1]["id"]
        except ValueError:
            filter_error = "Dates must look like 2026-10-08 (or a full ISO datetime)."
            events = []
        decorate_events(events)
        active_filters = {key: value for key, value in filters.items() if value}
        if duplicates_only:
            active_filters["duplicates_only"] = "true"
        return TEMPLATES.TemplateResponse(
            request,
            "index.html",
            {
                "events": events,
                "sources": sorted(PROVIDERS),
                "active": source,
                "filters": active_filters,
                "filter_error": filter_error,
                "older_id": older_id,
                "paged": before_id is not None,
                "verifications": ["valid", "invalid", "unsigned", "no_secret"],
                "configured": sorted(secrets),
                "dead_letters": dead_letters(),
                # Rule mappings let the preview form start from a rule's transform and tweak it.
                "transform_rules": (
                    {} if getattr(request.state, "dashboard_read_only", False)
                    else {rule.name: rule.transform for rule in rules if rule.transform}
                ),
            },
        )

    @app.get(
        "/events/{event_id}",
        tags=["dashboard"],
        summary="Event detail page",
        openapi_extra={auth.DASHBOARD_READ_EXTENSION: True},
        response_class=HTMLResponse,
        responses={404: {"description": "No such event (an HTML page).", "content": {"text/html": {}}}},
    )
    def event_page(event_id: EventId, request: Request) -> HTMLResponse:
        """A shareable page for one event: body, headers, forwards, replay and transform preview."""
        event = store.get(event_id)
        if event is not None:
            decorate_events([event])
        return TEMPLATES.TemplateResponse(
            request,
            "event.html",
            {
                "event": event,
                "transform_rules": (
                    {} if getattr(request.state, "dashboard_read_only", False)
                    else {rule.name: rule.transform for rule in rules if rule.transform}
                ),
            },
            status_code=200 if event else 404,
        )

    return app


def _forward_ok(forward: dict) -> bool:
    status = forward["status_code"]
    return status is not None and 200 <= status < 300


def _pretty(body: str) -> str:
    try:
        return json.dumps(json.loads(body), indent=2)
    except ValueError:
        return body


def _slack_challenge(source: str, body: bytes) -> str | None:
    """The ``challenge`` of a Slack ``url_verification`` request, which must be echoed back."""
    if source != "slack":
        return None
    try:
        payload = json.loads(body)
    except ValueError:
        return None
    if not isinstance(payload, dict) or payload.get("type") != "url_verification":
        return None
    challenge = payload.get("challenge")
    return challenge if isinstance(challenge, str) else None


app = create_app()
