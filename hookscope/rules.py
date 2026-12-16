"""Forwarding (fan-out) rules.

A rule says "when an accepted event from <source> of type <event type> arrives,
POST it to <target_url>". Rules are loaded from a JSON file (``HOOKSCOPE_RULES``)
so they can live next to the deployment config::

    {
      "rules": [
        {"name": "billing", "source": "stripe", "event_types": ["invoice.paid"],
         "target_url": "https://billing.internal/webhooks/stripe"},
        {"name": "ci", "source": "github", "event_types": ["push", "pull_request"],
         "target_url": "http://localhost:3000/github"}
      ]
    }

``source`` and ``event_types`` are optional; an omitted field matches everything.
Forwarded requests carry the original body and headers (so signatures still
verify) plus ``X-HookScope-Forward: <rule name>``. Rejected deliveries (bad or
missing signature) are never forwarded.

A rule with ``"format": "slack"`` posts a readable summary of the event to a
Slack incoming webhook instead of the raw payload (see ``hookscope.slack``).
The provider's headers are not sent in that case, so signatures never leak
into Slack.

A rule with a ``transform`` mapping sends a new JSON document built from the
payload with JSONPath expressions (see ``hookscope.transform``). The original
signature would not match the new body, so provider headers are not sent either.

A rule with a ``retry`` policy re-sends a failed forward with exponential backoff::

    {"name": "ci", "target_url": "http://ci.internal/hook",
     "retry": {"attempts": 4, "backoff_seconds": 2, "max_backoff_seconds": 60}}

Only transient failures are retried: no response at all (connection error,
timeout), ``408``, ``425``, ``429`` and ``5xx``. The wait before attempt *n+1*
is ``backoff_seconds * 2**(n-1)``, raised to the target's ``Retry-After`` when
it sends one, and capped at ``max_backoff_seconds``. ``"retry": 3`` is short
for ``{"attempts": 3}``. Without ``retry`` a forward is attempted once.
Every attempt is recorded, and a rule that is backing off never delays the
other rules' deliveries for the same event.
"""

from __future__ import annotations

import heapq
import hmac
import json
import os
import re
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from .circuit import CIRCUIT_OPEN_ERROR, CircuitBreaker
from .limits import LIMIT_ERRORS, ForwardLimits
from .predicates import matches_where, validate_where
from .providers import PROVIDERS
from .replay import (
    FORWARD_SIGNATURE_HEADER,
    REPLAY_HEADER,
    InvalidTargetError,
    ReplayResult,
    replay_headers,
    send_replay_request,
    validate_target,
)
from .slack import slack_message
from .storage import RuleDefinition
from .store import body_bytes
from .transform import InvalidTransformError, apply_transform, validate_mapping

FORWARD_HEADER = "X-HookScope-Forward"
FORWARD_EVENT_ID_HEADER = "X-HookScope-Event-Id"
FORWARDABLE_STATUSES = {"valid", "no_secret"}
FORMATS = ("raw", "slack")
RETRYABLE_STATUS_CODES = {408, 425, 429}
MAX_ATTEMPTS = 10
MAX_BACKOFF_SECONDS = 3600.0
MIN_FORWARD_TIMEOUT_SECONDS = 0.001
MAX_FORWARD_TIMEOUT_SECONDS = 120.0
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
FORWARD_ENV = re.compile(r"\$\{env:(HOOKSCOPE_FORWARD_[A-Z0-9_]+)\}")
RESERVED_HEADERS = {
    "host", "content-length", "transfer-encoding", "connection", "keep-alive", "te",
    "trailer", "upgrade", "expect", "proxy-authorization", "proxy-authenticate",
    "proxy-connection", "x-request-id", REPLAY_HEADER.lower(), FORWARD_HEADER.lower(),
    FORWARD_EVENT_ID_HEADER.lower(),
}


class InvalidRuleError(ValueError):
    pass


@dataclass(frozen=True)
class RetryPolicy:
    """How often, and how patiently, to re-send a forward that failed transiently."""

    attempts: int = 1
    backoff_seconds: float = 1.0
    max_backoff_seconds: float = 60.0

    def delay(self, attempt: int, retry_after: float | None = None) -> float:
        """Seconds to wait after failed attempt number ``attempt`` (1-based)."""
        wait = self.backoff_seconds * 2 ** (attempt - 1)
        if retry_after is not None:
            wait = max(wait, retry_after)
        return min(wait, self.max_backoff_seconds)

    def to_dict(self) -> dict[str, int | float]:
        return {
            "attempts": self.attempts,
            "backoff_seconds": self.backoff_seconds,
            "max_backoff_seconds": self.max_backoff_seconds,
        }


def status_is_retryable(status: int | None) -> bool:
    return status is None or status in RETRYABLE_STATUS_CODES or status >= 500


def is_retryable(result: ReplayResult) -> bool:
    """Transient failures worth another try: no response, 408/425/429 or a server error."""
    return (
        result.error not in LIMIT_ERRORS
        and result.error != CIRCUIT_OPEN_ERROR
        and status_is_retryable(result.status_code)
    )


def is_dead_letter(forward: dict, rule: ForwardRule | None) -> bool:
    """Whether a (rule, event)'s latest stored attempt is a failure that nothing will retry.

    A failure is dead when the error is permanent (a non-retryable 4xx), the rule's attempts
    are used up, or the rule no longer exists. A transient failure with attempts left is
    still backing off, so it is not dead yet.
    """
    status = forward["status_code"]
    if status is not None and 200 <= status < 300:
        return False
    if (
        rule is None
        or forward.get("error") in LIMIT_ERRORS
        or forward.get("error") == CIRCUIT_OPEN_ERROR
        or not status_is_retryable(status)
    ):
        return True
    return forward["attempt"] >= rule.retry.attempts


@dataclass(frozen=True)
class ForwardRule:
    name: str
    target_url: str
    source: str | None = None
    event_types: tuple[str, ...] = ()
    format: str = "raw"
    transform: dict | None = None
    retry: RetryPolicy = field(default_factory=RetryPolicy)

    where: tuple[dict, ...] = ()
    enabled: bool = True
    headers: dict[str, str] = field(default_factory=dict)
    timeout_seconds: float | None = None
    signing_secret: str | None = None
    rate_per_second: float | None = None
    burst: int = 1
    max_concurrency: int | None = None
    priority: int = 0
    stop: bool = False

    def matches(self, event: dict) -> bool:
        if not self.enabled or event["verification"] not in FORWARDABLE_STATUSES:
            return False
        if self.source and event["source"] != self.source:
            return False
        if self.event_types and event_type(event) not in self.event_types:
            return False
        return matches_where(event["body"], self.where)

    def to_dict(self) -> RuleDefinition:
        return {
            "name": self.name,
            "target_url": self.target_url,
            "source": self.source,
            "event_types": list(self.event_types),
            "format": self.format,
            "transform": self.transform,
            "retry": self.retry.to_dict(),
            **({"where": list(self.where)} if self.where else {}),
            **({"enabled": False} if not self.enabled else {}),
            **({"headers": dict(self.headers)} if self.headers else {}),
            **({"timeout_seconds": self.timeout_seconds} if self.timeout_seconds is not None else {}),
            **({"signing_secret": self.signing_secret} if self.signing_secret is not None else {}),
            **({"rate_per_second": self.rate_per_second} if self.rate_per_second is not None else {}),
            **({"burst": self.burst} if self.burst != 1 else {}),
            **({"max_concurrency": self.max_concurrency} if self.max_concurrency is not None else {}),
            **({"priority": self.priority} if self.priority else {}),
            **({"stop": True} if self.stop else {}),
        }


def event_type(event: dict) -> str | None:
    """Provider-specific event type: a header for GitHub (``X-GitHub-Event``) and Shopify
    (``X-Shopify-Topic``), the inner ``event.type`` for Slack ``event_callback`` payloads,
    else the JSON body's ``type``."""
    provider = PROVIDERS.get(event["source"])
    header = provider.event_type_header if provider else None
    if header:
        for key, value in event["headers"].items():
            if key.lower() == header:
                return value
        return None
    try:
        payload = json.loads(event["body"])
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    if provider and provider.event_envelope and payload.get("type") == provider.event_envelope[0]:
        inner = payload.get(provider.event_envelope[1])
        payload = inner if isinstance(inner, dict) else {}
    value = payload.get("type")
    return value if isinstance(value, str) else None


def parse_rules(data: object) -> list[ForwardRule]:
    """Validate rule definitions (a list, or a ``{"rules": [...]}`` object)."""
    if isinstance(data, dict):
        data = data.get("rules", [])
    if not isinstance(data, list):
        raise InvalidRuleError("rules must be a list or an object with a 'rules' list")

    rules: list[ForwardRule] = []
    seen: set[str] = set()
    for index, raw in enumerate(data):
        if not isinstance(raw, dict):
            raise InvalidRuleError(f"rule #{index} must be an object")
        name = raw.get("name") or f"rule-{index}"
        if not isinstance(name, str):
            raise InvalidRuleError(f"rule #{index}: name must be a string")
        if name in seen:
            raise InvalidRuleError(f"duplicate rule name '{name}'")
        seen.add(name)

        target_url = raw.get("target_url")
        if not isinstance(target_url, str):
            raise InvalidRuleError(f"rule '{name}': target_url is required")
        try:
            validate_target(target_url)
        except InvalidTargetError as exc:
            raise InvalidRuleError(f"rule '{name}': {exc}") from exc

        source = raw.get("source")
        if source is not None and source not in PROVIDERS:
            supported = sorted(PROVIDERS)
            raise InvalidRuleError(f"rule '{name}': unknown source '{source}'. Supported: {supported}")

        event_types = raw.get("event_types", [])
        if isinstance(event_types, str):
            event_types = [event_types]
        if not isinstance(event_types, list) or not all(isinstance(t, str) for t in event_types):
            raise InvalidRuleError(f"rule '{name}': event_types must be a list of strings")

        fmt = raw.get("format", "raw")
        if fmt not in FORMATS:
            raise InvalidRuleError(f"rule '{name}': format must be one of {list(FORMATS)}")

        transform = raw.get("transform")
        if transform is not None:
            if fmt != "raw":
                raise InvalidRuleError(f"rule '{name}': transform cannot be combined with format '{fmt}'")
            try:
                validate_mapping(transform)
            except InvalidTransformError as exc:
                raise InvalidRuleError(f"rule '{name}': {exc}") from exc

        enabled = raw.get("enabled", True)
        if not isinstance(enabled, bool):
            raise InvalidRuleError(f"rule '{name}': enabled must be a boolean")
        retry = parse_retry(raw.get("retry"), name)
        try:
            where = validate_where(raw.get("where", []))
        except ValueError as exc:
            raise InvalidRuleError(f"rule '{name}': {exc}") from exc
        headers = parse_forward_headers(raw.get("headers", {}))
        timeout = raw.get("timeout_seconds")
        if timeout is not None and (
            type(timeout) not in (int, float)
            or not MIN_FORWARD_TIMEOUT_SECONDS <= timeout <= MAX_FORWARD_TIMEOUT_SECONDS
        ):
            raise InvalidRuleError(f"rule '{name}': timeout_seconds must be a number between 0.001 and 120")
        signing_secret = raw.get("signing_secret")
        if signing_secret is not None and (
            not isinstance(signing_secret, str) or FORWARD_ENV.fullmatch(signing_secret) is None
        ):
            raise InvalidRuleError(f"rule '{name}': signing_secret must use ${{env:HOOKSCOPE_FORWARD_NAME}}")
        rate = raw.get("rate_per_second")
        if rate is not None and (type(rate) not in (int, float) or not 0.001 <= rate <= 10000):
            raise InvalidRuleError(f"rule '{name}': rate_per_second must be a number from 0.001 to 10000")
        burst = raw.get("burst", 1)
        if type(burst) is not int or not 1 <= burst <= 10000:
            raise InvalidRuleError(f"rule '{name}': burst must be an integer from 1 to 10000")
        if "burst" in raw and rate is None:
            raise InvalidRuleError(f"rule '{name}': burst requires rate_per_second")
        max_concurrency = raw.get("max_concurrency")
        if max_concurrency is not None and (
            type(max_concurrency) is not int or not 1 <= max_concurrency <= 10000
        ):
            raise InvalidRuleError(f"rule '{name}': max_concurrency must be an integer from 1 to 10000")
        priority = raw.get("priority", 0)
        if type(priority) is not int:
            raise InvalidRuleError(f"rule '{name}': priority must be an integer")
        stop = raw.get("stop", False)
        if type(stop) is not bool:
            raise InvalidRuleError(f"rule '{name}': stop must be a boolean")
        rules.append(
            ForwardRule(
                name, target_url, source, tuple(event_types), fmt, transform, retry, where, enabled,
                headers=headers,
                timeout_seconds=float(timeout) if timeout is not None else None,
                signing_secret=signing_secret,
                rate_per_second=float(rate) if rate is not None else None,
                burst=burst,
                max_concurrency=max_concurrency,
                priority=priority,
                stop=stop,
            )
        )
    return rules


def _valid_header_value(value: str) -> bool:
    return all(char == "\t" or " " <= char <= "~" for char in value)


def parse_forward_headers(raw: object) -> dict[str, str]:
    """Keep templates in rule definitions and reject ambiguous or unsafe headers."""
    if not isinstance(raw, dict):
        raise InvalidRuleError("headers must be an object mapping names to strings")
    headers: dict[str, str] = {}
    for name, value in raw.items():
        if not isinstance(name, str) or HEADER_NAME.fullmatch(name) is None:
            raise InvalidRuleError("invalid custom header name")
        lower = name.lower()
        if lower in RESERVED_HEADERS or lower.startswith("x-hookscope-") or lower in headers:
            raise InvalidRuleError("reserved or duplicated custom header name")
        if not isinstance(value, str) or not _valid_header_value(value):
            raise InvalidRuleError("custom header values must be HTTP-safe ASCII strings")
        if value != value.strip(" \t"):
            raise InvalidRuleError("custom header values cannot start or end with whitespace")
        if "${" in FORWARD_ENV.sub("", value):
            raise InvalidRuleError("header references must use ${env:HOOKSCOPE_FORWARD_NAME}")
        headers[lower] = value
    return headers


def _resolve_forward_headers(templates: dict[str, str]) -> dict[str, str]:
    def lookup(match: re.Match[str]) -> str:
        value = os.environ.get(match[1])
        if not value or not _valid_header_value(value):
            raise InvalidRuleError("custom header environment value is missing or invalid")
        return value

    resolved = {name: FORWARD_ENV.sub(lookup, value) for name, value in templates.items()}
    if any(value != value.strip(" \t") for value in resolved.values()):
        raise InvalidRuleError("custom header values cannot start or end with whitespace")
    return resolved


def parse_retry(raw: object, name: str) -> RetryPolicy:
    """Validate a rule's ``retry`` setting: omitted, an attempt count, or a policy object."""
    if raw is None:
        return RetryPolicy()
    if isinstance(raw, int) and not isinstance(raw, bool):
        raw = {"attempts": raw}
    if not isinstance(raw, dict):
        raise InvalidRuleError(f"rule '{name}': retry must be a number of attempts or an object")
    unknown = sorted(set(raw) - {"attempts", "backoff_seconds", "max_backoff_seconds"})
    if unknown:
        raise InvalidRuleError(f"rule '{name}': unknown retry setting(s) {unknown}")

    defaults = RetryPolicy()
    attempts = raw.get("attempts", defaults.attempts)
    if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= MAX_ATTEMPTS:
        raise InvalidRuleError(f"rule '{name}': retry attempts must be an integer from 1 to {MAX_ATTEMPTS}")
    values = {}
    for key in ("backoff_seconds", "max_backoff_seconds"):
        value = raw.get(key, getattr(defaults, key))
        is_number = isinstance(value, int | float) and not isinstance(value, bool)
        if not is_number or not 0 <= value <= MAX_BACKOFF_SECONDS:
            raise InvalidRuleError(
                f"rule '{name}': retry {key} must be a number from 0 to {MAX_BACKOFF_SECONDS:g}"
            )
        values[key] = float(value)
    if values["max_backoff_seconds"] < values["backoff_seconds"]:
        raise InvalidRuleError(f"rule '{name}': retry max_backoff_seconds is less than backoff_seconds")
    return RetryPolicy(attempts, values["backoff_seconds"], values["max_backoff_seconds"])


def load_rules(path: str | None, stored: Iterable[RuleDefinition] = ()) -> list[ForwardRule]:
    """Load rules from a JSON file; no path means no rules."""
    if not path:
        return parse_rules(list(stored))
    try:
        data = json.loads(Path(path).read_text())
    except OSError as exc:
        raise InvalidRuleError(f"cannot read rules file {path}: {exc}") from exc
    except ValueError as exc:
        raise InvalidRuleError(f"rules file {path} is not valid JSON: {exc}") from exc
    file_rules = parse_rules(data)
    file_names = {rule.name for rule in file_rules}
    stored_rules = parse_rules(list(stored))
    return file_rules + [rule for rule in stored_rules if rule.name not in file_names]


def matching_rules(event: dict, rules: Iterable[ForwardRule]) -> list[ForwardRule]:
    """Select rules in descending priority, preserving input order for ties."""
    selected = []
    for rule in sorted(rules, key=lambda rule: rule.priority, reverse=True):
        if rule.matches(event):
            selected.append(rule)
            if rule.stop:
                break
    return selected


def forward_event(
    event: dict,
    rule: ForwardRule,
    client: httpx.Client,
    *,
    circuit: CircuitBreaker | None = None,
    limits: ForwardLimits | None = None,
) -> ReplayResult:
    """POST the event to the rule's target with its original headers (or a Slack/transformed body)."""
    try:
        request = forward_request(event, rule, client)
    except InvalidRuleError as exc:
        return ReplayResult(rule.target_url, None, 0, error=str(exc))

    def send() -> ReplayResult:
        return send_replay_request(
            request, client, rule.target_url, sensitive=bool(rule.headers or rule.signing_secret)
        )

    def send_with_circuit() -> ReplayResult:
        return send() if circuit is None else circuit.send(rule.target_url, send)

    if limits is None:
        return send_with_circuit()
    with limits.admit(rule.name, rule.rate_per_second, rule.burst, rule.max_concurrency) as rejection:
        if rejection is not None:
            return ReplayResult(rule.target_url, None, 0, error=rejection)
        return send_with_circuit()


def forward_request(
    event: dict, rule: ForwardRule, client: httpx.Client, *, preview: bool = False
) -> httpx.Request:
    """Prepare the exact forwarding request without sending it or evaluating its match."""
    validate_target(rule.target_url)
    if rule.format == "slack":
        document = slack_message(event, rule.name, event_type(event))
    elif rule.transform is not None:
        document = apply_transform(rule.transform, event, event_type(event))
    else:
        document = None
    if document is not None:
        # The new JSON document replaces the original bytes too.
        new_event = {**event, "body": json.dumps(document), "body_base64": None}
        headers = {"Content-Type": "application/json", FORWARD_HEADER: rule.name}
    else:
        new_event = event
        headers = replay_headers(event)
        headers.pop(REPLAY_HEADER, None)
        headers = {
            name: value for name, value in headers.items() if name.lower() != FORWARD_EVENT_ID_HEADER.lower()
        }
        headers[FORWARD_HEADER] = rule.name
    _pass_on_request_id(headers, event)
    if rule.headers:
        templates = parse_forward_headers(rule.headers)
        overrides = dict.fromkeys(templates, "[redacted]") if preview else _resolve_forward_headers(templates)
        headers = {name: value for name, value in headers.items() if name.lower() not in overrides}
        headers.update(overrides)
    # Request options isolate this rule from other users of the shared client.
    extensions = None
    if rule.timeout_seconds is not None:
        extensions = {"timeout": httpx.Timeout(rule.timeout_seconds).as_dict()}
    request = client.build_request(
        "POST", rule.target_url, content=body_bytes(new_event), headers=headers, extensions=extensions
    )
    request.headers[FORWARD_EVENT_ID_HEADER] = str(event["id"])
    request.headers.pop(FORWARD_SIGNATURE_HEADER, None)
    if rule.signing_secret is not None:
        request.headers[FORWARD_SIGNATURE_HEADER] = (
            "[redacted]" if preview else _forward_signature(rule.signing_secret, request.content)
        )
    return request


def _forward_signature(reference: str, body: bytes) -> str:
    match = FORWARD_ENV.fullmatch(reference)
    secret = os.environ.get(match[1]) if match else None
    if not secret:
        raise InvalidRuleError("forward signing secret is missing or invalid")
    try:
        key = secret.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidRuleError("forward signing secret is missing or invalid") from None
    timestamp = str(int(time.time()))
    digest = hmac.digest(key, timestamp.encode("ascii") + b"." + body, "sha256").hex()
    return f"t={timestamp},v1={digest}"


def _pass_on_request_id(headers: dict[str, str], event: dict) -> None:
    """Let the target log the same id HookScope stored, unless the sender's own header already says so."""
    if event.get("request_id") and not any(name.lower() == "x-request-id" for name in headers):
        headers["X-Request-ID"] = event["request_id"]


def forward_attempts(
    event: dict,
    rule: ForwardRule,
    client: httpx.Client,
    *,
    circuit: CircuitBreaker | None = None,
    limits: ForwardLimits | None = None,
    first_attempt: int = 1,
) -> Iterator[tuple[int, ReplayResult, float | None]]:
    """Forward the event lazily, one attempt per ``next()``, following the rule's retry policy.

    Yields ``(attempt, result, delay)`` where ``delay`` is how long to wait before the
    next attempt, or None when there is none (success, permanent failure, or out of attempts).
    """
    for attempt in range(first_attempt, rule.retry.attempts + 1):
        result = forward_event(event, rule, client, circuit=circuit, limits=limits)
        if attempt == rule.retry.attempts or not is_retryable(result):
            yield attempt, result, None
            return
        yield attempt, result, rule.retry.delay(attempt, result.retry_after)


def deliver(
    event: dict,
    rules: Iterable[ForwardRule],
    client: httpx.Client,
    record: Callable[[ForwardRule, int, ReplayResult], None],
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    *,
    circuit: CircuitBreaker | None = None,
    limits: ForwardLimits | None = None,
    first_attempt: Callable[[ForwardRule], int] | None = None,
    can_attempt: Callable[[], bool] | None = None,
    skip_attempt: Callable[[ForwardRule], bool] | None = None,
) -> None:
    """Forward an event to every rule, interleaving retries.

    Every rule gets its first attempt straight away; retries wait for their backoff
    without holding up the other rules. ``record`` is called after each attempt.
    """
    now = clock()
    queue = [
        (now, index, rule, forward_attempts(
            event, rule, client, circuit=circuit, limits=limits,
            first_attempt=first_attempt(rule) if first_attempt is not None else 1,
        ))
        for index, rule in enumerate(rules) if rule.enabled
    ]
    heapq.heapify(queue)
    while queue:
        due, index, rule, attempts = heapq.heappop(queue)
        wait = due - clock()
        if wait > 0:
            sleep(wait)
        if can_attempt is not None and not can_attempt():
            return
        if skip_attempt is not None and skip_attempt(rule):
            continue
        attempt, result, delay = next(attempts)
        record(rule, attempt, result)
        if delay is not None:
            heapq.heappush(queue, (clock() + delay, index, rule, attempts))
