"""Settings, read once from the environment.

Every ``HOOKSCOPE_*`` variable is parsed here, so the full list of knobs lives in one place
and a mistyped value is reported at startup, together with any other mistyped values,
instead of one at a time as each part of the app happens to read its own variable.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TypeVar
from urllib.parse import urlsplit

from . import auth
from .logs import LOG_FORMATS, LOG_LEVELS
from .providers import PROVIDERS
from .retention import RetentionPolicy
from .store import DEFAULT_BUSY_TIMEOUT_MS, JOURNAL_MODES

DEFAULT_DB_PATH = "hookscope.db"
# Webhook payloads are small (GitHub caps its own at 25 MB and typical ones are a few KB).
DEFAULT_MAX_BODY_BYTES = 5 * 1024 * 1024
# Providers send a dozen or so headers; proxies add a few more. These are generous ceilings, there to
# stop a client that sends thousands of headers (or one enormous one) from filling the database.
DEFAULT_MAX_HEADERS = 100
DEFAULT_MAX_HEADER_BYTES = 32 * 1024
DEFAULT_DELIVERY_MAX_AGE_SECONDS = 24 * 60 * 60

T = TypeVar("T")


class ConfigError(ValueError):
    """One or more settings are invalid. ``errors`` has one message per problem."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("invalid configuration:\n" + "\n".join(f"  - {error}" for error in errors))


def max_body_bytes_from_env(env: Mapping[str, str]) -> int:
    raw = env.get("HOOKSCOPE_MAX_BODY_BYTES", "").strip()
    if not raw:
        return DEFAULT_MAX_BODY_BYTES
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        raise ValueError(f"HOOKSCOPE_MAX_BODY_BYTES must be a positive integer, got {raw!r}")
    return value


def positive_int_from_env(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}")
    return value


def log_format_from_env(env: Mapping[str, str]) -> str:
    raw = env.get("HOOKSCOPE_LOG_FORMAT", "").strip().lower() or "text"
    if raw not in LOG_FORMATS:
        raise ValueError(f"HOOKSCOPE_LOG_FORMAT must be one of {', '.join(LOG_FORMATS)}, got {raw!r}")
    return raw


def log_level_from_env(env: Mapping[str, str]) -> str:
    raw = env.get("HOOKSCOPE_LOG_LEVEL", "").strip().upper() or "INFO"
    if raw not in LOG_LEVELS:
        raise ValueError(f"HOOKSCOPE_LOG_LEVEL must be one of {', '.join(LOG_LEVELS)}, got {raw!r}")
    return raw


def journal_mode_from_env(env: Mapping[str, str]) -> str:
    raw = env.get("HOOKSCOPE_DB_JOURNAL_MODE", "").strip().lower() or "wal"
    if raw not in JOURNAL_MODES:
        raise ValueError(f"HOOKSCOPE_DB_JOURNAL_MODE must be one of {', '.join(JOURNAL_MODES)}, got {raw!r}")
    return raw


def busy_timeout_from_env(env: Mapping[str, str]) -> int:
    raw = env.get("HOOKSCOPE_DB_BUSY_TIMEOUT_MS", "").strip()
    if not raw:
        return DEFAULT_BUSY_TIMEOUT_MS
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        raise ValueError(f"HOOKSCOPE_DB_BUSY_TIMEOUT_MS must be a positive integer, got {raw!r}")
    return value


def database_url_from_env(env: Mapping[str, str]) -> str | None:
    value = env.get("HOOKSCOPE_DATABASE_URL", "").strip()
    if not value:
        return None
    try:
        url = urlsplit(value)
        if (
            value.startswith(("postgresql://", "postgres://"))
            and (url.netloc or url.path.startswith("/"))
            and "#" not in value
            and not any(char.isspace() or ord(char) < 32 for char in value)
        ):
            return value
    except ValueError:
        pass
    raise ValueError("HOOKSCOPE_DATABASE_URL must be a PostgreSQL URL (postgresql:// or postgres://)")


def secrets_from_env(env: Mapping[str, str]) -> dict[str, str]:
    """``HOOKSCOPE_SECRET_<SOURCE>`` for every supported source that has one set."""
    secrets = {}
    for source in PROVIDERS:
        value = env.get(f"HOOKSCOPE_SECRET_{source.upper()}")
        if value:
            secrets[source] = value
    return secrets


@dataclass(frozen=True)
class Settings:
    db_path: str = DEFAULT_DB_PATH
    rules_path: str | None = None
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    retention: RetentionPolicy = field(default_factory=RetentionPolicy)
    log_format: str = "text"
    log_level: str = "INFO"
    max_headers: int = DEFAULT_MAX_HEADERS
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES
    db_journal_mode: str = "wal"
    db_busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS
    # Secrets stay out of repr() so logging a Settings object cannot leak them.
    secrets: dict[str, str] = field(default_factory=dict, repr=False)
    admin_password: str | None = field(default=None, repr=False)

    delivery_max_age_seconds: int = DEFAULT_DELIVERY_MAX_AGE_SECONDS
    database_url: str | None = field(default=None, repr=False)
    dashboard_read_password: str | None = field(default=None, repr=False)
    session_secret: str | None = field(default=None, repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Parse the environment (``os.environ`` by default); raises ``ConfigError`` listing every
        invalid value, not just the first."""
        env = os.environ if env is None else env
        errors: list[str] = []

        def attempt(parse: Callable[[], T], fallback: T) -> T:
            try:
                return parse()
            except ValueError as exc:
                errors.append(str(exc))
                return fallback

        settings = cls(
            db_path=env.get("HOOKSCOPE_DB", "").strip() or DEFAULT_DB_PATH,
            rules_path=env.get("HOOKSCOPE_RULES", "").strip() or None,
            max_body_bytes=attempt(lambda: max_body_bytes_from_env(env), DEFAULT_MAX_BODY_BYTES),
            retention=attempt(lambda: RetentionPolicy.from_env(env), RetentionPolicy()),
            log_format=attempt(lambda: log_format_from_env(env), "text"),
            log_level=attempt(lambda: log_level_from_env(env), "INFO"),
            max_headers=attempt(
                lambda: positive_int_from_env(env, "HOOKSCOPE_MAX_HEADERS", DEFAULT_MAX_HEADERS),
                DEFAULT_MAX_HEADERS,
            ),
            max_header_bytes=attempt(
                lambda: positive_int_from_env(env, "HOOKSCOPE_MAX_HEADER_BYTES", DEFAULT_MAX_HEADER_BYTES),
                DEFAULT_MAX_HEADER_BYTES,
            ),
            db_journal_mode=attempt(lambda: journal_mode_from_env(env), "wal"),
            db_busy_timeout_ms=attempt(lambda: busy_timeout_from_env(env), DEFAULT_BUSY_TIMEOUT_MS),
            delivery_max_age_seconds=attempt(
                lambda: positive_int_from_env(
                    env, "HOOKSCOPE_DELIVERY_MAX_AGE_SECONDS", DEFAULT_DELIVERY_MAX_AGE_SECONDS
                ),
                DEFAULT_DELIVERY_MAX_AGE_SECONDS,
            ),
            secrets=secrets_from_env(env),
            admin_password=auth.password_from_env(env),
            dashboard_read_password=env.get("HOOKSCOPE_DASHBOARD_READ_PASSWORD", "").strip() or None,
            session_secret=env.get("HOOKSCOPE_SESSION_SECRET", "").strip() or None,
            database_url=attempt(lambda: database_url_from_env(env), None),
        )
        if errors:
            raise ConfigError(errors)
        return settings
