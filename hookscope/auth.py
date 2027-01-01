"""Optional password protection for the dashboard, JSON API and metrics.

Set ``HOOKSCOPE_ADMIN_PASSWORD`` to require credentials everywhere except the endpoints
that must stay public: ``/hooks/*`` (providers cannot log in; they are authenticated by
their signatures) and ``/healthz`` / ``/readyz`` (load balancer and orchestrator probes).
Without it, everything is open, as before, which suits local use but not a public deployment:
the API can replay events to arbitrary URLs and delete stored data.

Browsers can sign in at ``/login`` to use a signed session cookie. Scripts can use
HTTP Basic (any username) or ``Authorization: Bearer <password>``. Unauthenticated
requests get 401 with a ``WWW-Authenticate``
challenge. Scoped bearer tokens can authenticate API requests. The optional dashboard
viewer password grants only read access.
"""

from __future__ import annotations

import base64
import binascii
import hmac
from collections.abc import Mapping

from .dashboard_session import DashboardRole

PUBLIC_PREFIXES = ("/hooks/",)
PUBLIC_PATHS = frozenset({"/healthz", "/readyz"})
SCOPE_LEVELS = {"read": 1, "replay": 2, "admin": 3}
SCOPE_EXTENSION = "x-hookscope-scope"
DASHBOARD_READ_EXTENSION = "x-hookscope-dashboard-read"


def api_token_from_header(authorization: str | None) -> str | None:
    scheme, _, value = (authorization or "").partition(" ")
    value = value.strip()
    return value if scheme.lower() == "bearer" and value.startswith("hs_") else None


def scope_allows(scope: str, required: str | None) -> bool:
    return required in SCOPE_LEVELS and SCOPE_LEVELS.get(scope, 0) >= SCOPE_LEVELS[required]


def password_from_env(env: Mapping[str, str]) -> str | None:
    """The configured password, or None when protection is off (unset or blank)."""
    return env.get("HOOKSCOPE_ADMIN_PASSWORD", "").strip() or None


def is_public(path: str) -> bool:
    return path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES)


def _supplied_password(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    scheme, value = scheme.lower(), value.strip()
    if scheme == "bearer":
        return value
    if scheme == "basic":
        try:
            decoded = base64.b64decode(value, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
        # Basic credentials are "user:password"; the username is ignored.
        return decoded.partition(":")[2]
    return None


def password_role(supplied: str, password: str | None, read_password: str | None) -> DashboardRole | None:
    raw = supplied.encode()
    if password and hmac.compare_digest(raw, password.encode()):
        return "admin"
    if read_password and hmac.compare_digest(raw, read_password.encode()):
        return "read"
    return None


def is_authorized(authorization: str | None, password: str) -> bool:
    supplied = _supplied_password(authorization)
    if supplied is None:
        return False
    return hmac.compare_digest(supplied.encode(), password.encode())
