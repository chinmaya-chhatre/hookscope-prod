"""The providers HookScope knows, each described once.

Everything that differs between providers lives on one ``Provider`` object: how to verify the
signature, whether the signature covers the request URL, where the event type is found, and what to
tell someone replaying a request. Code elsewhere asks the registry instead of comparing a source name,
so supporting a new provider means adding one entry here.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from . import signatures
from .signatures import VerificationResult


def _header(headers: Mapping[str, str], name: str) -> str | None:
    return next((v for k, v in headers.items() if k.lower() == name), None)


def _digits(value: str | None) -> int | None:
    return int(value) if value and value.isdigit() else None


def _stripe_timestamp(headers: Mapping[str, str]) -> int | None:
    parts = (_header(headers, "stripe-signature") or "").split(",")
    return next((_digits(v) for k, _, v in (p.strip().partition("=") for p in parts) if k == "t"), None)


def _slack_timestamp(headers: Mapping[str, str]) -> int | None:
    return _digits(_header(headers, "x-slack-request-timestamp"))


def _svix_timestamp(headers: Mapping[str, str]) -> int | None:
    prefix = "svix" if _header(headers, "svix-signature") else "webhook"
    return _digits(_header(headers, f"{prefix}-timestamp"))


def _github_signatures(headers: Mapping[str, str]) -> list[tuple[str | None, str]]:
    value = _header(headers, "x-hub-signature-256")
    if not value:
        return []
    claimed, _, digest = value.partition("=")
    return [(claimed, digest)] if digest else [(None, value)]


def _stripe_signatures(headers: Mapping[str, str]) -> list[tuple[str | None, str]]:
    parts = (_header(headers, "stripe-signature") or "").split(",")
    return [(None, v) for k, _, v in (p.strip().partition("=") for p in parts) if k == "v1" and v]


def _slack_signatures(headers: Mapping[str, str]) -> list[tuple[str | None, str]]:
    version, _, digest = (_header(headers, "x-slack-signature") or "").partition("=")
    return [(None, digest)] if version == "v0" and digest else []


def _svix_signatures(headers: Mapping[str, str]) -> list[tuple[str | None, str]]:
    prefix = "svix" if _header(headers, "svix-signature") else "webhook"
    entries = (_header(headers, f"{prefix}-signature") or "").split()
    return [(None, d) for v, _, d in (e.partition(",") for e in entries) if v == "v1" and d]


def _single_header(name: str) -> Callable[[Mapping[str, str]], list[tuple[str | None, str]]]:
    def read(headers: Mapping[str, str]) -> list[tuple[str | None, str]]:
        value = _header(headers, name)
        return [(None, value)] if value else []

    return read


@dataclass(frozen=True)
class Provider:
    name: str
    verify: Callable[..., VerificationResult]
    # The header the signature travels in, as the provider documents it (for messages to people).
    signature_header: str = ""
    # Reads the signed timestamp from a request's headers (None if absent or malformed), and the
    # number of seconds either side of now that the verifier accepts it.
    timestamp_from: Callable[[Mapping[str, str]], int | None] | None = None
    timestamp_tolerance: int = 0
    # The signature as the provider sends it: (encoding, digest) it uses, and how to pull the digests
    # out of a request as (algorithm the sender names, digest text) pairs. Used to spot a signature made
    # with the wrong algorithm or in the wrong encoding.
    signature_form: tuple[str, str] | None = None
    signatures_from: Callable[[Mapping[str, str]], list[tuple[str | None, str]]] | None = None
    # Other header names the verifier accepts for the signature (lower case).
    signature_header_aliases: tuple[str, ...] = ()
    # The signature covers the public URL, so ``verify`` also needs it.
    url_signed: bool = False
    # The signature header whose value carries a timestamp, if the provider rejects stale requests.
    timestamp_header: str | None = None
    # Header holding the event type (lower case), when the provider does not put it in the body.
    event_type_header: str | None = None
    # (outer type, key) when an outer envelope wraps the real event, as Slack's ``event_callback`` does.
    event_envelope: tuple[str, str] | None = None
    # Where the provider's own id for this delivery is, for matching an event to the provider's
    # dashboard or logs: a header (lower case), or a key of the JSON body.
    delivery_id_header: str | None = None
    delivery_id_key: str | None = None
    # Extra advice shown above a rebuilt curl command.
    replay_note: str = ""

    @property
    def identifying_headers(self) -> tuple[str, ...]:
        """Lower-case names of the headers that show a request came from this provider.

        Its signature header (and aliases), plus the event type and delivery id headers it sends.
        """
        names = [self.signature_header, *self.signature_header_aliases]
        names += [self.event_type_header, self.delivery_id_header]
        return tuple(dict.fromkeys(name.lower() for name in names if name))

    @property
    def event_type_from(self) -> str:
        """Where the event type is found, in words."""
        if self.event_type_header:
            return f"header {self.event_type_header}"
        if self.event_envelope:
            outer, key = self.event_envelope
            return f"body type, or the type inside '{key}' when the outer type is '{outer}'"
        return "body type"

    @property
    def delivery_id_from(self) -> str | None:
        if self.delivery_id_header:
            return f"header {self.delivery_id_header}"
        if self.delivery_id_key:
            return f"body {self.delivery_id_key}"
        return None


PROVIDERS: dict[str, Provider] = {
    provider.name: provider
    for provider in (
        Provider(
            "github",
            signatures.verify_github,
            signature_header="X-Hub-Signature-256",
            signature_form=("hex", "SHA-256"),
            signatures_from=_github_signatures,
            event_type_header="x-github-event",
            delivery_id_header="x-github-delivery",
        ),
        Provider(
            "stripe",
            signatures.verify_stripe,
            signature_header="Stripe-Signature",
            signature_form=("hex", "SHA-256"),
            signatures_from=_stripe_signatures,
            timestamp_header="Stripe-Signature",
            timestamp_from=_stripe_timestamp,
            timestamp_tolerance=signatures.STRIPE_TOLERANCE_SECONDS,
            delivery_id_key="id",
        ),
        Provider(
            "shopify",
            signatures.verify_shopify,
            signature_header="X-Shopify-Hmac-Sha256",
            signature_form=("base64", "SHA-256"),
            signatures_from=_single_header("x-shopify-hmac-sha256"),
            event_type_header="x-shopify-topic",
            delivery_id_header="x-shopify-webhook-id",
        ),
        Provider(
            "slack",
            signatures.verify_slack,
            signature_header="X-Slack-Signature",
            signature_form=("hex", "SHA-256"),
            signatures_from=_slack_signatures,
            timestamp_header="X-Slack-Signature",
            timestamp_from=_slack_timestamp,
            timestamp_tolerance=signatures.SLACK_TOLERANCE_SECONDS,
            event_envelope=("event_callback", "event"),
            delivery_id_key="event_id",
        ),
        Provider(
            "twilio",
            signatures.verify_twilio,
            signature_header="X-Twilio-Signature",
            signature_form=("base64", "SHA-1"),
            signatures_from=_single_header("x-twilio-signature"),
            url_signed=True,
            delivery_id_header="i-twilio-idempotency-token",
            replay_note=(
                "Twilio signs the full public URL: use the URL Twilio was configured with, not this one."
            ),
        ),
        Provider(
            "svix",
            signatures.verify_svix,
            signature_header="svix-signature",
            signature_form=("base64", "SHA-256"),
            signatures_from=_svix_signatures,
            signature_header_aliases=("webhook-signature",),
            timestamp_header="svix-signature",
            timestamp_from=_svix_timestamp,
            timestamp_tolerance=signatures.SVIX_TOLERANCE_SECONDS,
            delivery_id_header="svix-id",
        ),
        Provider(
            "generic",
            signatures.verify_generic,
            signature_header="X-Signature",
            signature_form=("hex", "SHA-256"),
            signatures_from=_single_header("x-signature"),
        ),
    )
}


MAX_DELIVERY_ID = 128


def delivery_id(source: str, headers: Mapping[str, str], body: bytes) -> str | None:
    """The provider's own id for this delivery (``X-GitHub-Delivery``, a Stripe ``evt_...``), if sent."""
    provider = PROVIDERS.get(source)
    if provider is None:
        return None
    value: object = None
    if provider.delivery_id_header:
        value = next((v for k, v in headers.items() if k.lower() == provider.delivery_id_header), None)
    elif provider.delivery_id_key:
        try:
            payload = json.loads(body)
        except ValueError:
            return None
        value = payload.get(provider.delivery_id_key) if isinstance(payload, dict) else None
    if not isinstance(value, str) or not value.strip():
        return None
    value = value.strip()[:MAX_DELIVERY_ID]
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value


def get(source: str) -> Provider | None:
    return PROVIDERS.get(source)


def verify(
    source: str,
    body: bytes,
    headers: Mapping[str, str],
    secret: str | None,
    url: str = "",
    now: float | None = None,
) -> VerificationResult:
    """Check a delivery. ``now`` pins the clock for providers whose signature carries a timestamp."""
    if not secret:
        return VerificationResult("no_secret", f"no secret configured for '{source}'")
    provider = PROVIDERS[source]
    if provider.url_signed:
        return provider.verify(body, headers, secret, url)
    if now is not None and "now" in inspect.signature(provider.verify).parameters:
        return provider.verify(body, headers, secret, now=now)
    return provider.verify(body, headers, secret)
