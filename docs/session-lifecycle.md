# Session Lifecycle & Thread Safety

## Single-Instance Rule

`EpicAuth` manages an authenticated server session internally. Follow these rules in every application:

1. **Construct once per EpicAuth application**: Instantiate `EpicAuth(...)` once at startup (e.g., at module/service initialization or in your dependency injection container).
2. **Call `init()` once**: `client.init()` negotiates a server-issued `session_id` and marks the client initialized. Calling `init()` again on an already-initialized client raises `AlreadyInitializedError`.
3. **Reuse the same instance**: Pass that same `EpicAuth` instance to every module, route handler, or worker thread. Never construct a new `EpicAuth` per request, and never pass `session_id` manually.
4. **Re-initializing after `logout()`**: Calling `client.logout()` notifies the server and clears `_session_id`, `_user_data`, and `_initialized` (even if the server returns an error). After `logout()`, you may call `client.init()` again to start a fresh session.

## Internal Concurrency Guarantees

`EpicAuth` is thread-safe out of the box — do **not** wrap it in an external `threading.Lock`:

- **State Lock (`threading.RLock`)**: Protects reads and writes to `_session_id`, `_initialized`, `_user_data`, and `_app_data`.
- **Lifecycle Lock (`threading.Lock`)**: Serializes `init()` and `logout()` transitions. If multiple threads race to call `init()` at startup, exactly one initializes the session and the remaining callers receive `AlreadyInitializedError`.

## Immutable Snapshot Accessors

`client.user_data` and `client.app_data` return frozen dataclasses (`@dataclass(frozen=True)`):

- `UserData.subscriptions` is stored as an immutable `tuple[Subscription, ...]`.
- Callers can safely read `client.user_data` or `client.app_data` from any thread without locks or defensive copying; attempting to mutate any attribute raises `dataclasses.FrozenInstanceError`.

## Redacted `repr()` and `str()`

`repr(client)` and `str(client)` expose only non-sensitive metadata:

```python
EpicAuth(name='MyApp', ownerid='owner12345', version='1.0.0', base_url='https://epicauth.cc/api/1.3/', initialized=True, authenticated=False)
```

The internal `_session_id` and any token file contents are never included in string representations.

## Ed25519 Signature & Anti-Replay Verification

Every non-exempt API response (`init`, `license`, `login`, `register`, `upgrade`, `check`, `checkblacklist`, `var`, `getvar`, `setvar`, `ban`, `webhook`, `fetchOnline`, `fetchStats`, `chatget`, `chatsend`, `changeUsername`, `logout`) is verified before returning data:

1. Both `x-signature-ed25519` and `x-signature-timestamp` headers must be present (`MissingSignatureHeadersError`).
2. `abs(server_timestamp - local_utc_timestamp)` must be `<= 25` seconds (`ClockDesyncError`).
3. The Ed25519 signature over `timestamp + raw_response_body` must validate against `public_key` (`SignatureVerificationError`).

Endpoints exempt from response signing per EpicAuth API v1.3: `file`, `log`, `2faenable`, `2fadisable`.
