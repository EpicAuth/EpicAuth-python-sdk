# AI Assistant Integration Guide (`epicauth` Python SDK)

This document defines strict rules for AI coding assistants (Cursor, Antigravity, GitHub Copilot, Claude, ChatGPT, etc.) integrating the `epicauth` Python package (`github.com/epicauth-org/EpicAuth-python-sdk`) into a user's Python project.

---

## 1. Mandatory Rule: Ask the User for Real Credentials First

**NEVER silently hardcode fake or placeholder credentials and present the integration as ready-to-run.**

Before generating final working integration code, you **MUST ask the user** for their EpicAuth application snippet / credentials from **https://epicauth.cc/app**:

1. **`name`** — Application Name (`EpicAuth(name=...)`)
2. **`ownerid`** — Owner ID (`EpicAuth(ownerid=...)`)
3. **`version`** — Application Version (e.g., `"1.0"`, `EpicAuth(version=...)`)
4. **`hash_to_check`** *(optional)* — Binary/script checksum (e.g., `hash_to_check=get_checksum()`) if hash checking is enabled in the dashboard.

*(Note: EpicAuth API v1.3 used by this Python SDK does **not** require a `secret` field.)*

Users copy their app initialization snippet directly from the EpicAuth Dashboard (**https://epicauth.cc/app**) in this format:

```python
EpicAuthApp = EpicAuth(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    version="1.0",
    hash_to_check=get_checksum(),
)
```

- Pass `name`, `ownerid`, and `version` directly in the `EpicAuth(...)` constructor — **do not force the user to move them into environment variables**, since these are static client application identifiers copied from the dashboard.
- Ask the user to paste their real snippet or values from **https://epicauth.cc/app** before finalizing runnable code.

---

## 2. Mandatory Rule: Single-Instance Session Lifecycle

`EpicAuth` (also aliased as `Client`) encapsulates server-side session state (`_session_id`, `_initialized`, `_user_data`, `_app_data`) privately inside the client instance.

- **Construct once, `init()` once**: Create `EpicAuth` once at startup, call `EpicAuthApp.init()` once, and reuse that **same** instance for every subsequent call (`license`, `login`, `register`, `var`, `get_var`, `set_var`, `file`, `check`, `logout`, etc.).
- **Never recreate `EpicAuth` per request or per handler**: Constructing a new `EpicAuth` starts an uninitialized instance with no session ID. Re-running `init()` creates duplicate server sessions and risks rate-limiting or session invalidation.
- **Multi-app exception**: The single-instance rule means **one `EpicAuth` instance per EpicAuth application**. Only construct separate instances if the same process intentionally connects to *different* EpicAuth applications.
- **Never pass `session_id` manually**: `_session_id` is private and automatically attached to every session-bound request.
- **Do not wrap `EpicAuth` in an external `threading.Lock`**:
  - `EpicAuth` is thread-safe internally (`threading.RLock` for state reads/writes and a dedicated `threading.Lock` for `init()` / `logout()` lifecycle transitions).
  - Share the same `EpicAuth` instance directly across threads, workers, or background tasks.

---

## 3. Verified Python API Quick-Check (Avoid Common Hallucinations)

Always verify your generated Python code against these exact names and signatures:

| Concept | Correct Python API | Common Mistake to Avoid |
|---|---|---|
| Import | `from epicauth import EpicAuth` | `import epic_auth` |
| Client construction | `EpicAuth(name=..., ownerid=..., version=..., hash_to_check=...)` | Passing `owner_id=` or `secret=` |
| Initialize session | `EpicAuthApp.init()` | Calling `init()` before every request |
| License auth | `user = EpicAuthApp.license(key)` | Passing `session_id=` manually |
| User login + 2FA | `user = EpicAuthApp.login(username, password, code=code)` | Passing `pass_=` instead of `password=` |
| Reading user data | `EpicAuthApp.user_data` (returns frozen `UserData` or `None`) | Mutating `user_data.username` or `.subscriptions` |
| Reading app stats | `EpicAuthApp.app_data` (returns frozen `AppData` or `None`) | Accessing `app_data.numUsers` (it is `num_users`) |
| Checking init state | `EpicAuthApp.is_initialized` or `EpicAuthApp.check_init()` | Accessing `EpicAuthApp.sessionid` |
| Error handling | `except ApiError:`, `except SignatureError:`, `except EpicAuthError:` | Checking `EpicAuthApp.response.success` (removed in v2.0) |

---

## 4. Reference Integration Template

```python
import hashlib
import sys
import threading

from epicauth import EpicAuth, EpicAuthError


def get_checksum() -> str:
    md5_hash = hashlib.md5()
    with open(sys.argv[0], "rb") as f:
        md5_hash.update(f.read())
    return md5_hash.hexdigest()


# Replace with the snippet copied from https://epicauth.cc/app
EpicAuthApp = EpicAuth(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    version="1.0",
    hash_to_check=get_checksum(),
)

# 1. Initialize once at startup
EpicAuthApp.init()

# 2. Authenticate on the same instance
key = input("License key: ").strip()
user = EpicAuthApp.license(key)
print(f"Logged in as {user.username} (subscription: {user.subscription})")

# 3. Share the same client safely across threads
def background_check() -> None:
    try:
        print("Background session valid:", EpicAuthApp.check())
    except EpicAuthError as exc:
        print("Session check failed:", exc)

worker = threading.Thread(target=background_check)
worker.start()
worker.join()
```

For full details, see [docs/getting-started.md](docs/getting-started.md), [docs/session-lifecycle.md](docs/session-lifecycle.md), and [docs/api-reference.md](docs/api-reference.md).
