# Changelog

All notable changes to the `epicauth` Python SDK are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-26

### Added
- **Zero-dependency runtime**: Uses Python's standard library (`urllib.request`, `winreg`, `hashlib`) and pure-Python RFC 8032 Ed25519 signature verification — no more `requests`, `pywin32`, `discord-interactions`, `qrcode`, or `pillow` runtime dependencies.
- **Single-instance, thread-safe session lifecycle**: Internal session state (`_session_id`, `_initialized`, `_user_data`, `_app_data`) is encapsulated behind `threading.RLock` / `threading.Lock` and never passed manually by callers.
- **Redacted `__repr__` and `__str__`**: Never exposes session IDs or sensitive tokens in logs or tracebacks.
- **Frozen snapshot dataclasses**: `UserData`, `Subscription`, `AppData`, `ChatMessage`, `TwoFactorData`, and `ClientConfig` (`@dataclass(frozen=True)`).
- **Typed exception hierarchy**: `EpicAuthError`, `InvalidConfigError`, `InvalidApplicationError`, `NotInitializedError`, `AlreadyInitializedError`, `SignatureError`, `MissingSignatureHeadersError`, `ClockDesyncError`, `SignatureVerificationError`, `MissingSubscriptionsError`, `BlacklistedError`, `OutdatedVersionError`, `ApiError` (`APIError`), and `NetworkError`.
- **Resilient JSON parsing**: Handles numeric strings, `"N/A"`, `null`, floats, camelCase aliases (`sessionId`, `appInfo`, `twoFactor`), and server typos (`sucess`).
- **PEP 561 typing support** (`py.typed`), `Client` alias for `EpicAuth`, optional `ClientConfig`, custom `transport`, and injectable `clock` for deterministic testing.
- **AI-friendly documentation**: Added `AGENTS.md`, `llms.txt`, `docs/getting-started.md`, `docs/session-lifecycle.md`, and `docs/api-reference.md`.
- **CI & PyPI Trusted Publishing (OIDC)**: Added `.github/workflows/ci.yml` and `.github/workflows/release.yml`.

### Changed (Breaking Changes & Migration from 1.x)
- **No `sys.exit(1)` or interactive `input()` / `img.show()`**: All error conditions raise typed `EpicAuthError` subclasses instead of terminating the process. `enable_2fa(code=None)` returns `TwoFactorData | None`, and `disable_2fa(code=...)` accepts the 6-digit code directly as an argument.
- **Explicit exceptions instead of `self.response.success`**: Methods raise `ApiError` (or a specific subclass like `OutdatedVersionError` or `BlacklistedError`) on failure and return typed data directly (`UserData`, `AppData`, `str`, `bytes`, `bool`).
- **Frozen snapshots**: `client.user_data` and `client.app_data` return `None` before authentication/stats fetch and return immutable `@dataclass(frozen=True)` instances afterward (`app_data.num_users`, `app_data.online_users`, `user_data.subscriptions` as a `tuple[Subscription, ...]`).
- **`hash_to_check` is now optional**: `EpicAuth(name=..., ownerid=..., version=...)` works without passing `hash_to_check`.
- **Snake-case primary API**: Primary method names follow PEP 8 (`check_init`, `check_blacklist`, `get_var`, `set_var`, `fetch_online`, `fetch_stats`, `chat_get`, `chat_send`, `change_username`, `enable_2fa`, `disable_2fa`). Legacy v1.x camelCase names remain available as aliases on `EpicAuth`.
- **`init()` payload field**: Sends `version` (API v1.3 parity with Go/Rust/Ruby/PHP/TS SDKs) and supports optional `token_path` (`token` + SHA-256 `thash`).
- **`file()` return value**: Returns raw UTF-8 encoded `bytes` of the server `contents` field (parity with Go/Rust/Ruby/PHP SDKs).
- **Minimum Python version**: Requires Python 3.10+.

## [1.1.0] - Legacy

- Initial PyPI release with synchronous `requests`-based client.
