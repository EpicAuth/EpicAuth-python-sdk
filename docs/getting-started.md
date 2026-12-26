# Getting Started with `epicauth` (Python SDK)

## 1. Requirements & Installation

`epicauth` requires **Python 3.10+** and has **zero runtime dependencies**.

```bash
pip install epicauth
```

## 2. Copy Your Application Snippet from the Dashboard

Sign in to the EpicAuth Dashboard at **https://epicauth.cc/app** and copy your application credentials directly:

- **`name`** — Manage Applications → Application Name
- **`ownerid`** — Account Settings → OwnerID
- **`version`** — Your application's configured version (e.g., `"1.0"`)
- **`hash_to_check`** *(optional)* — Checksum of your script/executable if hash checking is enabled

*(EpicAuth API v1.3 does not require a `secret` field.)*

```python
EpicAuthApp = EpicAuth(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    version="1.0",
    hash_to_check=get_checksum(),  # optional
)
```

## 3. License-Key Authentication

```python
import hashlib
import sys
from epicauth import EpicAuth, OutdatedVersionError, EpicAuthError


def get_checksum() -> str:
    md5_hash = hashlib.md5()
    with open(sys.argv[0], "rb") as f:
        md5_hash.update(f.read())
    return md5_hash.hexdigest()


EpicAuthApp = EpicAuth(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    version="1.0",
    hash_to_check=get_checksum(),
)

try:
    EpicAuthApp.init()
    key = input("License key: ").strip()
    user = EpicAuthApp.license(key)
    print(f"Welcome {user.username}! Subscription: {user.subscription}")
except OutdatedVersionError as exc:
    print(f"Please update your app: {exc.download_url or 'contact developer'}")
except EpicAuthError as exc:
    print(f"Auth failed: {exc}")
```

## 4. Username & Password Login (with Optional 2FA)

```python
import getpass
from epicauth import EpicAuth

EpicAuthApp = EpicAuth(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    version="1.0",
)

EpicAuthApp.init()
user = EpicAuthApp.login(
    username=input("Username: ").strip(),
    password=getpass.getpass("Password: "),
    code=input("2FA Code (optional): ").strip() or None,
)
print(f"Logged in as {user.username}, expires={user.expires}")
```

## 5. Optional Configuration (`ClientConfig`)

You can pass keyword options directly to `EpicAuth(...)` or build a frozen `ClientConfig`:

```python
from epicauth import ClientConfig, EpicAuth

config = ClientConfig(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    version="1.0",
    hash_to_check="optional-checksum",
    token_path="/path/to/token.txt",
    timeout=20.0,
)
EpicAuthApp = EpicAuth(config=config)
```

Next, read [Session Lifecycle & Thread Safety](session-lifecycle.md) and the [API Reference](api-reference.md).
