# EpicAuth Python SDK

Official **zero-dependency** Python SDK for [**EpicAuth**](https://epicauth.cc) (API v1.3) — licensing, user authentication, HWID locking, remote variables, protected files, webhooks, chat, 2FA, and Ed25519-verified sessions.

[![PyPI version](https://img.shields.io/pypi/v/epicauth.svg)](https://pypi.org/project/epicauth/)
[![Python versions](https://img.shields.io/pypi/pyversions/epicauth.svg)](https://pypi.org/project/epicauth/)
[![License](https://img.shields.io/badge/license-Elastic%20License%202.0-blue.svg)](LICENSE)

## Features

- **Zero runtime dependencies**: Built purely on the Python 3.10+ standard library (`urllib.request`, `winreg`, `hashlib`) with pure-Python RFC 8032 Ed25519 signature verification.
- **Single-instance, thread-safe session lifecycle**: Encapsulates `_session_id`, `_initialized`, `_user_data`, and `_app_data` behind `threading.RLock` and `threading.Lock`. Callers never pass `session_id` manually.
- **Immutable snapshots**: `client.user_data` and `client.app_data` return `@dataclass(frozen=True)` snapshots (`subscriptions` is an immutable `tuple`).
- **Redacted representation**: `repr(client)` and `str(client)` never leak session IDs or sensitive tokens.
- **Full API v1.3 parity**: `init`, `license`, `login`, `register`, `upgrade`, `check`, `check_blacklist`, `var`, `get_var`, `set_var`, `ban`, `file`, `webhook`, `log`, `fetch_online`, `fetch_stats`, `chat_get`, `chat_send`, `change_username`, `logout`, `enable_2fa`, and `disable_2fa`.
- **Cryptographic response verification**: Enforces Ed25519 signatures and a ±25s anti-replay timestamp window on every non-exempt response.
- **Typed exceptions & PEP 561 types**: Full type annotations (`py.typed`) and granular exceptions (`ApiError`, `SignatureError`, `ClockDesyncError`, `OutdatedVersionError`, `BlacklistedError`, etc.).

## Installation

```bash
pip install epicauth
```

Requires **Python 3.10+**.

## Quick Start

Copy your application snippet directly from the EpicAuth Dashboard at **https://epicauth.cc/app**:

```python
import hashlib
import sys
from epicauth import EpicAuth, EpicAuthError


def get_checksum() -> str:
    md5_hash = hashlib.md5()
    with open(sys.argv[0], "rb") as f:
        md5_hash.update(f.read())
    return md5_hash.hexdigest()


# Create ONE client per EpicAuth application
EpicAuthApp = EpicAuth(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    version="1.0",
    hash_to_check=get_checksum(),  # optional
)

try:
    # 1. Initialize once at startup
    EpicAuthApp.init()

    # 2. Authenticate on the same instance
    key = input("License key: ").strip()
    user = EpicAuthApp.license(key)
    print(f"Authenticated as {user.username} (subscription: {user.subscription})")

    # 3. Use any session-bound endpoint (session_id is managed automatically)
    print("Session valid:", EpicAuthApp.check())
    stats = EpicAuthApp.fetch_stats()
    print(f"Users: {stats.num_users}, Online: {stats.online_users}")
except EpicAuthError as exc:
    print(f"EpicAuth error: {exc}")
```

## Documentation

- [Getting Started](docs/getting-started.md) — installation, dashboard credentials, and examples.
- [Session Lifecycle & Thread Safety](docs/session-lifecycle.md) — single-instance pattern, locking guarantees, `__repr__` redaction, and frozen snapshots.
- [API Reference](docs/api-reference.md) — complete method signatures, data models, and exception hierarchy.
- [AI Integration Guide](AGENTS.md) & [llms.txt](llms.txt) — rules and quick reference for AI coding assistants.
- [Changelog & Migration Guide](CHANGELOG.md) — upgrading from `epicauth` 1.x to 2.0.

## Development & Testing

```bash
git clone https://github.com/epicauth-org/EpicAuth-python-sdk.git
cd EpicAuth-python-sdk
pip install -e ".[dev]"

pytest -v
ruff check src tests examples
mypy src
python -m build
twine check dist/*
```

## License

EpicAuth Python SDK is licensed under the **Elastic License 2.0**. See [`LICENSE`](LICENSE) for details.
