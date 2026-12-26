# API Reference

## Client Construction

```python
from epicauth import EpicAuth, Client, ClientConfig
```

`Client` is an alias for `EpicAuth`.

```python
EpicAuth(
    name: str | ClientConfig | None = None,
    ownerid: str | None = None,
    version: str | None = None,
    hash_to_check: str | None = None,
    *,
    config: ClientConfig | None = None,
    base_url: str = DEFAULT_BASE_URL,
    token_path: str | None = None,
    public_key: str = DEFAULT_PUBLIC_KEY,
    timeout: float = 15.0,
    transport: Transport | None = None,
    clock: Callable[[], float] | None = None,
)
```

### Properties & State Helpers

| Member | Return Type | Description |
|---|---|---|
| `client.name` | `str` | Configured application name |
| `client.ownerid` | `str` | Configured Owner ID |
| `client.version` | `str` | Configured application version |
| `client.base_url` | `str` | Configured EpicAuth API URL |
| `client.is_initialized` | `bool` | `True` if `init()` succeeded and an active session is held |
| `client.is_authenticated` | `bool` | `True` if a user is currently authenticated |
| `client.user_data` | `UserData \| None` | Immutable snapshot of authenticated user data |
| `client.app_data` | `AppData \| None` | Immutable snapshot of cached application stats |
| `client.get_hwid()` | `str` | Cross-platform machine hardware identifier |
| `client.check_init()` | `None` | Raises `NotInitializedError` if not initialized |

## API v1.3 Methods

| Method | Signature | Returns |
|---|---|---|
| `init` | `init()` | `EpicAuth` (`self`) |
| `license` | `license(key: str, code: str \| None = None, hwid: str \| None = None)` | `UserData` |
| `login` | `login(username: str, password: str, code: str \| None = None, hwid: str \| None = None)` | `UserData` |
| `register` | `register(username: str, password: str, key: str, hwid: str \| None = None)` | `UserData` |
| `upgrade` | `upgrade(username: str, key: str)` | `str` |
| `check` | `check()` | `bool` |
| `check_blacklist` | `check_blacklist(hwid: str \| None = None)` | `bool` (`False` if clean; raises `BlacklistedError` if blacklisted) |
| `var` | `var(name: str)` | `str` |
| `get_var` | `get_var(name: str)` | `str` |
| `set_var` | `set_var(name: str, value: str)` | `bool` |
| `ban` | `ban()` | `bool` |
| `file` | `file(file_id: str)` | `bytes` |
| `webhook` | `webhook(web_id: str, param: str = "", body: str = "", content_type: str = "")` | `str` |
| `log` | `log(message: str)` | `bool` |
| `fetch_online` | `fetch_online()` | `int \| None` |
| `fetch_stats` | `fetch_stats()` | `AppData` |
| `chat_get` | `chat_get(channel: str)` | `tuple[ChatMessage, ...]` |
| `chat_send` | `chat_send(channel: str, message: str)` | `bool` |
| `change_username` | `change_username(new_username: str)` | `bool` |
| `logout` | `logout()` | `bool` |
| `enable_2fa` | `enable_2fa(code: str \| None = None)` | `TwoFactorData \| None` |
| `disable_2fa` | `disable_2fa(code: str)` | `bool` |

*(Legacy v1.x aliases `checkinit`, `checkblacklist`, `getvar`, `setvar`, `fetchOnline`, `fetchStats`, `chatGet`, `chatSend`, `changeUsername`, `enable2fa`, and `disable2fa` are retained on `EpicAuth` for backward compatibility.)*

## Frozen Data Models

All models are `@dataclass(frozen=True)`:

- **`UserData`**: `username: str`, `ip: str`, `hwid: str`, `expires: int`, `createdate: int`, `lastlogin: int`, `subscription: str`, `subscriptions: tuple[Subscription, ...]`
- **`Subscription`**: `subscription: str`, `key: str`, `expiry: str`, `timeleft: int`, `level: str`
- **`AppData`**: `num_users: int`, `num_keys: int`, `app_ver: str`, `customer_panel: str`, `online_users: int`
- **`ChatMessage`**: `author: str`, `message: str`, `timestamp: int`
- **`TwoFactorData`**: `secret_code: str`, `qr_code: str`
- **`ClientConfig`**: `name`, `ownerid`, `version`, `hash_to_check`, `base_url`, `token_path`, `public_key`, `timeout`, `transport`, `clock`

## Exception Hierarchy

All SDK exceptions inherit from `EpicAuthError`:

```text
EpicAuthError
├── InvalidConfigError
├── InvalidApplicationError
├── NotInitializedError
├── AlreadyInitializedError
├── SignatureError
│   ├── MissingSignatureHeadersError
│   ├── ClockDesyncError          (.clock_diff: int)
│   └── SignatureVerificationError
├── MissingSubscriptionsError
├── BlacklistedError
├── OutdatedVersionError          (.download_url: str | None)
├── ApiError (alias: APIError)    (.status_code: int | None)
└── NetworkError
```
