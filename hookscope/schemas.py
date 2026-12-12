"""Request and response models for the HTTP API.

They exist so that the OpenAPI document (`/openapi.json`, `/docs`) describes every response
precisely, and so that responses are checked against that description. They mirror what the
store and the delivery code already produce; they do not change any JSON.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, model_serializer

Verification = Literal["valid", "invalid", "unsigned", "no_secret"]
VERIFICATION_DESCRIPTION = (
    "Signature check result: `valid`, `invalid` (wrong or malformed), `unsigned` (no signature "
    "header) or `no_secret` (nothing configured for this source, so the delivery was accepted)."
)


# ---------------------------------------------------------------------------------- responses


class ErrorDetail(BaseModel):
    field: str = Field(description="Where the problem is, e.g. `query.limit` or `body.target_url`.")
    message: str
    type: str = Field(description="Pydantic's name for the kind of problem.")


class ErrorBody(BaseModel):
    code: str = Field(
        description="Stable and machine-readable: `event_not_found`, `validation_error`, ...",
        examples=["event_not_found"],
    )
    message: str = Field(description="For people; may be reworded.", examples=["event not found"])
    request_id: str | None = Field(default=None, description="The `X-Request-ID` of the failed request.")
    details: list[ErrorDetail] | None = Field(default=None, description="Per-field problems, if any.")


class ErrorOut(BaseModel):
    """Every error the API answers with, whatever its status."""

    error: ErrorBody


def error_responses(*codes: int) -> dict[int | str, dict[str, Any]]:
    """OpenAPI ``responses`` entries for the standard ``{"error": {...}}`` body of these statuses."""
    return {code: {"model": ErrorOut} for code in codes}


class HealthOut(BaseModel):
    status: str = Field(examples=["ok"])
    version: str = Field(examples=["0.1.0"])


class ProviderOut(BaseModel):
    """One supported webhook provider and how HookScope treats it."""

    name: str = Field(examples=["github"])
    path: str = Field(description="Where the provider should send its webhooks.", examples=["/hooks/github"])
    secret_env: str = Field(
        description="The environment variable holding its signing secret.",
        examples=["HOOKSCOPE_SECRET_GITHUB"],
    )
    secret_configured: bool = Field(
        description="Whether that variable is set; if not, events are `no_secret`."
    )
    url_signed: bool = Field(
        description="The signature covers the public URL, so it must match what the provider calls."
    )
    timestamp_header: str | None = Field(description="The signature header that carries a timestamp, if any.")
    event_type_from: str = Field(description="Where the event type is read from.")
    delivery_id_from: str | None = Field(
        description="Where the provider's delivery id is read from, if it sends one."
    )


class CheckOut(BaseModel):
    ok: bool
    latency_ms: float = Field(description="How long the check took.")
    error: str | None = Field(default=None, description="Why it failed; absent when it passed.")


class ReadyOut(BaseModel):
    status: Literal["ready", "not_ready"]
    version: str = Field(examples=["0.1.0"])
    checks: dict[str, CheckOut] = Field(description="One entry per dependency, e.g. `database`.")


class DiagnosisOut(BaseModel):
    """Why a signature check failed, and what to change."""

    cause: str = Field(
        description="A short stable identifier, e.g. `missing_signature` or `stale_timestamp`.",
        examples=["secret_whitespace"],
    )
    message: str = Field(description="What went wrong, in one sentence.")
    fix: str = Field(description="What to change, in one sentence.")


class ReceiveOut(BaseModel):
    """What a provider gets back from `POST /hooks/{source}`."""

    id: int = Field(description="Id of the stored event.")
    verification: Verification = Field(description=VERIFICATION_DESCRIPTION)
    reason: str = Field(description="Why verification failed; empty when it passed.")
    forwarded_to: list[str] = Field(description="Names of the forwarding rules this event matched.")
    diagnosis: DiagnosisOut | None = Field(
        default=None, description="Why a rejected delivery failed; null when it was not rejected."
    )


class SlackChallengeOut(BaseModel):
    """The reply to Slack's endpoint verification handshake (`url_verification`)."""

    challenge: str


class EventOut(BaseModel):
    id: int
    delivery_id: str | None = Field(
        default=None, description="Provider-supplied delivery ID, if available at capture time."
    )
    duplicate_of: int | None = Field(
        default=None, description="Original capture ID for a duplicate delivery, otherwise null."
    )
    source: str = Field(examples=["github"])
    received_at: str = Field(description="UTC time of receipt, ISO 8601.")
    headers: dict[str, str] = Field(description="Request headers; credential headers are `[redacted]`.")
    body: str = Field(description="Request body as text (lossy if it was not valid UTF-8).")
    verification: Verification = Field(description=VERIFICATION_DESCRIPTION)
    reason: str
    body_base64: str | None = Field(
        description="The exact bytes received, base64-encoded; only set when the body is not valid UTF-8."
    )
    request_id: str | None = Field(
        description="`X-Request-ID` of the delivery (the sender's or a generated one); null for older events."
    )
    diagnosis: DiagnosisOut | None = Field(
        description="Why a rejected (`invalid` or `unsigned`) delivery failed and what to change; else null."
    )


class ForwardOut(BaseModel):
    """One delivery attempt of an event to a forwarding rule's target."""

    id: int
    event_id: int
    rule: str = Field(description="Name of the forwarding rule.")
    target_url: str
    forwarded_at: str
    status_code: int | None = Field(description="The target's HTTP status; null when unreachable.")
    elapsed_ms: int
    error: str = Field(description="Connection error, if the target could not be reached.")
    attempt: int = Field(description="1 for the first try, then 2, 3, ... for retries and re-sends.")


class DeadLetterOut(ForwardOut):
    """A forward whose latest attempt failed for good (retries used up, or a permanent error)."""

    resendable: bool = Field(description="False when the rule has since been removed from the rules file.")


class ReplayOut(BaseModel):
    """The outcome of sending a stored event to a URL."""

    target_url: str
    status_code: int | None = Field(description="The target's HTTP status; null when it was unreachable.")
    elapsed_ms: int
    response_body: str = Field(description="The start of the target's response body.")
    error: str
    ok: bool = Field(description="True for any status below 400.")


class ResendOut(BaseModel):
    """Acceptance of a durable re-send job. Delivery results appear in the forward history."""

    delivery_id: int
    event_id: int
    rule: str
    state: Literal["queued"]


class RetryPolicyOut(BaseModel):
    attempts: int
    backoff_seconds: float
    max_backoff_seconds: float


class RuleOut(BaseModel):
    priority: int = Field(default=0, strict=True, description="Higher values are evaluated first.")
    stop: bool = Field(default=False, strict=True, description="End rule selection when this rule matches.")
    rate_per_second: float | None = Field(
        default=None, ge=0.001, le=10000, description="Forwarding admission tokens refilled per second."
    )
    burst: int = Field(default=1, ge=1, le=10000, description="Token bucket capacity.")
    max_concurrency: int | None = Field(
        default=None, ge=1, le=10000, description="Maximum simultaneous forwarding attempts for this rule."
    )
    signing_secret: str | None = Field(
        default=None, description="Environment reference for outbound signing."
    )
    timeout_seconds: float | None = Field(
        default=None,
        ge=0.001,
        le=120,
        description="Per-operation forwarding timeout in seconds. Null uses the HTTP client default.",
    )
    headers: dict[str, str] = Field(default_factory=dict, description="Custom outbound header templates.")
    enabled: bool = Field(default=True, strict=True, description="False pauses rule forwarding.")
    where: list[dict[str, Any]] = Field(default_factory=list)
    name: str
    target_url: str
    source: str | None = Field(description="Only events from this source match; null for any.")
    event_types: list[str] = Field(description="Only these event types match; empty for any.")
    format: str = Field(examples=["raw"])
    transform: dict[str, Any] | None
    retry: RetryPolicyOut

    @model_serializer(mode="wrap")
    def serialize_rule(self, handler):
        """Omit default values introduced after the original response contract."""
        data = handler(self)
        if self.priority == 0:
            data.pop("priority", None)
        if not self.stop:
            data.pop("stop", None)
        if self.rate_per_second is None:
            data.pop("rate_per_second", None)
        if self.burst == 1:
            data.pop("burst", None)
        if self.max_concurrency is None:
            data.pop("max_concurrency", None)
        if self.signing_secret is None:
            data.pop("signing_secret", None)
        if self.timeout_seconds is None:
            data.pop("timeout_seconds", None)
        if not self.headers:
            data.pop("headers", None)
        if not self.where:
            data.pop("where", None)
        if self.enabled:
            data.pop("enabled", None)
        return data


class RuleTransferOut(BaseModel):
    rules: list[RuleOut]


class RuleChangeOut(BaseModel):
    id: int = Field(description="Monotonic history cursor, independent of event ids.")
    name: str
    changed_at: str = Field(description="UTC ISO 8601 time of the committed change.")
    actor: Literal["programmatic", "anonymous", "admin_basic", "admin_bearer"] = Field(
        description="Access context; the shared administrator password does not identify a person."
    )
    before: dict[str, Any] | None = Field(description="Previous stored definition; null on creation.")
    after: dict[str, Any] | None = Field(description="New stored definition; null on deletion.")


class RuleDeleteOut(BaseModel):
    name: str = Field(description="The stored rule that was removed.")
    deleted: Literal[True] = Field(description="Deletion committed successfully.")


class CurlOut(BaseModel):
    command: str = Field(description="A shell command that sends this event to this HookScope again.")
    omitted_headers: list[str] = Field(description="Credential headers that were never stored.")


class PurgeOut(BaseModel):
    removed: int
    remaining: int


class PreparedRuleRequestOut(BaseModel):
    method: str
    url: str = Field(description="Prepared URL with embedded user credentials removed.")
    headers: list[tuple[str, str]] = Field(description="Prepared header pairs, with credentials redacted.")
    redacted_headers: list[str]
    body_text: str | None = Field(description="Exact UTF-8 text, or null for non-UTF-8 bytes.")
    body_base64: str = Field(description="Exact prepared body bytes, always base64 encoded.")
    body_bytes: int


class RulePreviewOut(BaseModel):
    event_id: int
    rule: str
    event_type: str | None
    matches: bool
    request: PreparedRuleRequestOut


class RulePreviewRequest(BaseModel):
    rule: str = Field(min_length=1, description="Current effective rule to inspect.")


class TransformPreviewOut(BaseModel):
    event_id: int
    event_type: str | None
    rule: str | None
    matches: bool | None = Field(
        description="Whether the rule would forward this event; null for an ad-hoc transform."
    )
    output: Any = Field(description="The document the transform produces for this event.")


# ----------------------------------------------------------------------------------- requests


class ReplayRequest(BaseModel):
    target_url: str = Field(
        description="Absolute http(s) URL to send the stored event to.",
        examples=["https://example.com/webhooks"],
    )


class PurgeRequest(BaseModel):
    older_than: str | None = Field(
        default=None, description="ISO date or datetime; older events go.", examples=["2026-09-01"]
    )
    keep_last: int | None = Field(
        default=None, description="Keep only this many newest events.", examples=[1000]
    )


class TransformPreviewRequest(BaseModel):
    rule: str | None = Field(
        default=None, description="Name of a rule whose transform to preview.", examples=["notify-slack"]
    )
    transform: dict[str, Any] | None = Field(
        default=None,
        description="An ad-hoc mapping to preview.",
        examples=[{"kind": "$.type", "repo": "$.repository.full_name"}],
    )
