"""Sign and verify browser sessions without storing credentials in the cookie."""

from __future__ import annotations

import json
from secrets import token_urlsafe
from typing import Literal

from itsdangerous import BadData, URLSafeTimedSerializer

COOKIE_NAME = "hookscope_session"
SESSION_MAX_AGE_SECONDS = 8 * 60 * 60
DashboardRole = Literal["admin", "read"]


class DashboardSessions:
    def __init__(self, secret: str | None, password: str, read_password: str | None):
        # Changing either password invalidates sessions even with a persistent signing key.
        salt = json.dumps(["hookscope-dashboard-session-v1", password, read_password])
        self._signer = URLSafeTimedSerializer(secret or token_urlsafe(32), salt=salt)

    def issue(self, role: DashboardRole) -> str:
        return self._signer.dumps(role)

    def role(self, cookie: str | None) -> DashboardRole | None:
        if not cookie:
            return None
        try:
            role = self._signer.loads(cookie, max_age=SESSION_MAX_AGE_SECONDS)
        except BadData:
            return None
        if role == "admin":
            return "admin"
        if role == "read":
            return "read"
        return None
