"""Typed exception hierarchy for the EpicAuth Python SDK."""

from __future__ import annotations


class EpicAuthError(Exception):
    """Base exception for all EpicAuth SDK errors."""


class InvalidConfigError(EpicAuthError):
    """Raised when required client configuration fields are missing or invalid."""


class InvalidApplicationError(EpicAuthError):
    """Raised when the server reports ``EpicAuth_Invalid``."""

    def __init__(self, message: str = "This application does not exist") -> None:
        super().__init__(message)


class NotInitializedError(EpicAuthError):
    """Raised when a session-bound method is called before ``init()``."""

    def __init__(
        self, message: str = "Client is not initialized; call init() first"
    ) -> None:
        super().__init__(message)


class AlreadyInitializedError(EpicAuthError):
    """Raised when ``init()`` is called on an already-initialized client."""

    def __init__(self, message: str = "Client is already initialized") -> None:
        super().__init__(message)


class SignatureError(EpicAuthError):
    """Base exception for Ed25519 signature and anti-replay verification failures."""


class MissingSignatureHeadersError(SignatureError):
    """Raised when a non-exempt API response omits required signature headers."""

    def __init__(
        self, message: str = "Missing signature or timestamp in response headers"
    ) -> None:
        super().__init__(message)


class ClockDesyncError(SignatureError):
    """Raised when the server timestamp differs from local UTC time by more than 25s."""

    def __init__(self, clock_diff: int, message: str | None = None) -> None:
        self.clock_diff = clock_diff
        default_msg = (
            f"Time difference is too large ({clock_diff}s); sync your system clock"
        )
        super().__init__(message or default_msg)


class SignatureVerificationError(SignatureError):
    """Raised when Ed25519 signature verification fails."""

    def __init__(self, message: str = "Signature verification failed") -> None:
        super().__init__(message)


class MissingSubscriptionsError(EpicAuthError):
    """Raised when an authentication response lacks user subscription data."""

    def __init__(
        self, message: str = "Missing or invalid user subscriptions"
    ) -> None:
        super().__init__(message)


class BlacklistedError(EpicAuthError):
    """Raised when the client's HWID or IP is blacklisted."""

    def __init__(self, message: str = "Client is blacklisted") -> None:
        super().__init__(message)


class OutdatedVersionError(EpicAuthError):
    """Raised when the application version is outdated."""

    def __init__(
        self, download_url: str | None = None, message: str | None = None
    ) -> None:
        self.download_url = download_url or None
        if message is not None:
            final_msg = message
        elif self.download_url:
            final_msg = (
                f"Application is outdated; download update at: {self.download_url}"
            )
        else:
            final_msg = "Application version is outdated"
        super().__init__(final_msg)


class ApiError(EpicAuthError):
    """Raised for general EpicAuth API errors or non-2xx HTTP responses."""

    def __init__(
        self,
        message: str = "EpicAuth API error",
        *,
        status_code: int | None = None,
    ) -> None:
        self.status_code = status_code
        super().__init__(message)


class NetworkError(EpicAuthError):
    """Raised when an HTTP transport or JSON decoding failure occurs."""


# Convenience alias matching Go/Ruby naming conventions
APIError = ApiError

__all__ = [
    "APIError",
    "AlreadyInitializedError",
    "ApiError",
    "BlacklistedError",
    "ClockDesyncError",
    "EpicAuthError",
    "InvalidApplicationError",
    "InvalidConfigError",
    "MissingSignatureHeadersError",
    "MissingSubscriptionsError",
    "NetworkError",
    "NotInitializedError",
    "OutdatedVersionError",
    "SignatureError",
    "SignatureVerificationError",
]
