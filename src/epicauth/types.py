"""Immutable data models, configuration, and resilient JSON parsing helpers."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .crypto import DEFAULT_BASE_URL, DEFAULT_PUBLIC_KEY

# Transport callable: (url, encoded_body, timeout) -> (status_code, headers, raw_body_bytes)
Transport = Callable[[str, bytes, float], tuple[int, Mapping[str, str], bytes]]


@dataclass(frozen=True)
class Subscription:
    """Immutable snapshot of a single subscription attached to a user."""

    subscription: str
    key: str
    expiry: str
    timeleft: int
    level: str


@dataclass(frozen=True)
class UserData:
    """Immutable snapshot of an authenticated user's profile and subscriptions."""

    username: str
    ip: str
    hwid: str
    expires: int
    createdate: int
    lastlogin: int
    subscription: str
    subscriptions: tuple[Subscription, ...]


@dataclass(frozen=True)
class AppData:
    """Immutable snapshot of aggregate application statistics."""

    num_users: int
    num_keys: int
    app_ver: str
    customer_panel: str
    online_users: int


@dataclass(frozen=True)
class ChatMessage:
    """Immutable snapshot of a single message in an EpicAuth chat channel."""

    author: str
    message: str
    timestamp: int


@dataclass(frozen=True)
class TwoFactorData:
    """Immutable snapshot of TOTP setup data returned when enabling 2FA."""

    secret_code: str
    qr_code: str


@dataclass(frozen=True)
class ClientConfig:
    """Configuration used to construct an :class:`~epicauth.EpicAuth` client.

    Obtain ``name``, ``ownerid``, and ``version`` from https://epicauth.cc/app.
    """

    name: str
    ownerid: str
    version: str
    hash_to_check: str | None = None
    base_url: str = DEFAULT_BASE_URL
    token_path: str | None = None
    public_key: str = DEFAULT_PUBLIC_KEY
    timeout: float = 15.0
    transport: Transport | None = None
    clock: Callable[[], float] | None = None


def flex_int(value: Any) -> int:
    """Parse ints, floats, numeric strings, ``"N/A"``, or ``None`` into an ``int``."""
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text or text.lower() in {"n/a", "null", "none"}:
            return 0
        try:
            return int(text)
        except ValueError:
            try:
                return int(float(text))
            except ValueError:
                return 0
    return 0


def flex_uint(value: Any) -> int:
    """Parse non-negative numeric values, numeric strings, ``"N/A"``, or ``None``."""
    parsed = flex_int(value)
    return parsed if parsed >= 0 else 0


__all__ = [
    "AppData",
    "ChatMessage",
    "ClientConfig",
    "Subscription",
    "Transport",
    "TwoFactorData",
    "UserData",
    "flex_int",
    "flex_uint",
]
