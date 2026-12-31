"""Generate opaque API credentials and derive their storage keys."""

import hashlib
import secrets
from dataclasses import dataclass
from uuid import uuid4


@dataclass(frozen=True)
class ApiToken:
    token_id: str
    scope: str


@dataclass(frozen=True)
class ApiTokenSummary:
    token_id: str
    scope: str
    revoked: bool


def new_api_token() -> tuple[str, str]:
    return uuid4().hex, "hs_" + secrets.token_urlsafe(32)


def api_token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
