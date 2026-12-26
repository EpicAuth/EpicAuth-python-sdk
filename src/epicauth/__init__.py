"""Official zero-dependency Python SDK for EpicAuth API v1.3."""

from ._version import __version__
from .client import Client, EpicAuth
from .crypto import (
    DEFAULT_BASE_URL,
    DEFAULT_PUBLIC_KEY,
    MAX_CLOCK_DRIFT_SECONDS,
    sha256_hex,
    verify_signature,
)
from .errors import (
    AlreadyInitializedError,
    APIError,
    ApiError,
    BlacklistedError,
    ClockDesyncError,
    EpicAuthError,
    InvalidApplicationError,
    InvalidConfigError,
    MissingSignatureHeadersError,
    MissingSubscriptionsError,
    NetworkError,
    NotInitializedError,
    OutdatedVersionError,
    SignatureError,
    SignatureVerificationError,
)
from .hwid import get_hwid
from .types import (
    AppData,
    ChatMessage,
    ClientConfig,
    Subscription,
    Transport,
    TwoFactorData,
    UserData,
)

__all__ = [
    "APIError",
    "AlreadyInitializedError",
    "ApiError",
    "AppData",
    "BlacklistedError",
    "ChatMessage",
    "Client",
    "ClientConfig",
    "ClockDesyncError",
    "DEFAULT_BASE_URL",
    "DEFAULT_PUBLIC_KEY",
    "EpicAuth",
    "EpicAuthError",
    "InvalidApplicationError",
    "InvalidConfigError",
    "MAX_CLOCK_DRIFT_SECONDS",
    "MissingSignatureHeadersError",
    "MissingSubscriptionsError",
    "NetworkError",
    "NotInitializedError",
    "OutdatedVersionError",
    "SignatureError",
    "SignatureVerificationError",
    "Subscription",
    "Transport",
    "TwoFactorData",
    "UserData",
    "__version__",
    "get_hwid",
    "sha256_hex",
    "verify_signature",
]
