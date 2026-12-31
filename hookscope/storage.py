"""Backend-independent records and operations used by the app and delivery worker."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Literal, Protocol, TypedDict, runtime_checkable

from .api_tokens import ApiToken, ApiTokenSummary

RuleDefinition = dict[str, object]
ResendResult = int | Literal["event_not_found", "forward_not_found", "delivery_in_progress"]
DeliveryExpiryReason = Literal["invalid_rule_snapshot", "max_age_exceeded"]


class EventRecord(TypedDict):
    id: int
    source: str
    received_at: str
    headers: dict[str, str]
    body: str
    verification: str
    reason: str
    body_base64: str | None
    request_id: str | None
    diagnosis: dict[str, str] | None
    delivery_id: str | None
    duplicate_of: int | None


class ForwardRecord(TypedDict):
    id: int
    event_id: int
    rule: str
    target_url: str
    forwarded_at: str
    status_code: int | None
    elapsed_ms: int
    error: str
    attempt: int


class DeadLetterRecord(ForwardRecord):
    delivery_state: str | None
    delivery_attempt: int | None


class DeliveryJob(TypedDict):
    id: int
    event_id: int
    attempt: int
    rule_definition: str | None
    enqueued_at: float


class RuleChange(TypedDict):
    id: int
    name: str
    changed_at: str
    actor: str
    before: RuleDefinition | None
    after: RuleDefinition | None


DeliverySelector = Callable[[EventRecord], Sequence[RuleDefinition]]


@runtime_checkable
class Storage(Protocol):
    """Persistence interface for events, rules, delivery leases and forward attempts.

    Implementations keep a capture and its selected jobs atomic, and reject stale claims
    before updating a delivery or recording its attempt.
    """

    def create_api_token(self, *, scope: str = "read") -> tuple[str, str]:
        """Return the token ID and its one-time plaintext credential."""
        ...

    def active_api_token_id(self, token: str) -> str | None:
        """Resolve an active credential. Return None for unknown or revoked credentials."""
        ...

    def active_api_token(self, token: str) -> ApiToken | None:
        """Resolve the ID and scope of an active credential."""
        ...

    def list_api_tokens(self) -> list[ApiTokenSummary]:
        """List token metadata, including revoked entries, without credentials or digests."""
        ...

    def revoke_api_token(self, token_id: str) -> bool:
        """Revoke an active token by ID and report whether its state changed."""
        ...

    def save_rule(
        self, definition: RuleDefinition, *, overwrite: bool = True, actor: str = "programmatic"
    ) -> bool: ...

    def import_rules(self, definitions: list[RuleDefinition], *, actor: str = "programmatic") -> bool: ...

    def replace_rule(self, definition: RuleDefinition, *, actor: str = "programmatic") -> bool: ...

    def delete_rule(self, name: str, *, actor: str = "programmatic") -> bool: ...

    def rule_history(
        self, name: str | None = None, limit: int = 50, before_id: int | None = None
    ) -> list[RuleChange]: ...

    def stored_rules(self) -> list[RuleDefinition]: ...

    def add(
        self,
        source: str,
        headers: dict[str, str],
        body: str,
        verification: str,
        reason: str,
        raw_body: bytes | None = None,
        request_id: str | None = None,
        diagnosis: dict[str, str] | None = None,
        delivery_id: str | None = None,
        *,
        select_deliveries: DeliverySelector | None = None,
    ) -> int: ...

    def check_writable(self, timeout: float = 1.0) -> None: ...

    def get(self, event_id: int) -> EventRecord | None: ...

    def list(
        self,
        limit: int = 50,
        source: str | None = None,
        q: str | None = None,
        since: str | None = None,
        until: str | None = None,
        verification: str | None = None,
        before_id: int | None = None,
        *,
        duplicates_only: bool = False,
    ) -> list[EventRecord]: ...

    def enqueue_resend(self, event_id: int, definition: RuleDefinition, now: float) -> ResendResult: ...

    def add_forward(
        self,
        event_id: int,
        rule: str,
        target_url: str,
        status_code: int | None,
        elapsed_ms: int,
        error: str = "",
        attempt: int = 1,
        *,
        delivery_state: str | None = None,
        delivery_claim: tuple[int, str] | None = None,
        delivery_next_attempt_at: float | None = None,
    ) -> int | None: ...

    def claim_deliveries(
        self,
        token: str,
        now: float,
        lease_seconds: int,
        event_id: int | None = None,
        *,
        max_age_seconds: int | None = None,
    ) -> list[DeliveryJob]: ...

    def renew_deliveries(self, token: str, lease_seconds: int) -> bool: ...

    def release_deliveries(self, token: str) -> None: ...

    def expire_delivery(self, delivery_id: int, token: str, reason: DeliveryExpiryReason) -> None: ...

    def purge(
        self,
        older_than: str | None = None,
        keep_last: int | None = None,
        *,
        protect_active_deliveries: bool = False,
    ) -> int: ...

    def count(self) -> int: ...

    def queue_depth(self) -> int: ...

    def delivery_counts(self) -> list[tuple[str, str, int]]: ...

    def failure_counts(self) -> list[tuple[str, str, int]]: ...

    def forward_counts(self) -> list[tuple[str, str, int]]: ...

    def list_forwards(self, event_id: int) -> list[ForwardRecord]: ...

    def latest_forwards(self) -> list[ForwardRecord]: ...

    def dead_letter_candidates(self) -> list[DeadLetterRecord]: ...

    def forwards_by_event(self, event_ids: list[int]) -> dict[int, list[ForwardRecord]]: ...
