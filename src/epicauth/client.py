"""Stateful, thread-safe client for the EpicAuth API v1.3."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

from ._version import __version__
from .crypto import (
    DEFAULT_BASE_URL,
    DEFAULT_PUBLIC_KEY,
    MAX_CLOCK_DRIFT_SECONDS,
    sha256_hex,
    verify_signature,
)
from .errors import (
    AlreadyInitializedError,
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
    SignatureVerificationError,
)
from .hwid import current_username, get_hwid
from .types import (
    AppData,
    ChatMessage,
    ClientConfig,
    Subscription,
    Transport,
    TwoFactorData,
    UserData,
    flex_int,
    flex_uint,
)

_SIGNATURE_EXEMPT_TYPES = frozenset({"file", "log", "2faenable", "2fadisable"})


class EpicAuth:
    """Stateful, thread-safe client for the EpicAuth API v1.3.

    Create **one** :class:`EpicAuth` instance per EpicAuth application, call
    :meth:`init` once at startup, and reuse that same instance across threads
    for all subsequent calls. Internal session state (including the server-issued
    session ID) is fully encapsulated behind internal locks and never passed
    manually by callers.
    """

    def __init__(
        self,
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
    ) -> None:
        if isinstance(name, ClientConfig):
            if config is not None:
                raise InvalidConfigError(
                    "Pass either a positional ClientConfig or config=..., not both"
                )
            cfg = name
        elif config is not None:
            cfg = config
        else:
            cfg = ClientConfig(
                name="" if name is None else str(name),
                ownerid="" if ownerid is None else str(ownerid),
                version="" if version is None else str(version),
                hash_to_check=hash_to_check,
                base_url=base_url,
                token_path=token_path,
                public_key=public_key,
                timeout=timeout,
                transport=transport,
                clock=clock,
            )

        self._name = cfg.name.strip()
        self._ownerid = cfg.ownerid.strip()
        self._version = cfg.version.strip()
        self._hash_to_check = (
            cfg.hash_to_check.strip()
            if cfg.hash_to_check and cfg.hash_to_check.strip()
            else None
        )
        self._base_url = (cfg.base_url or DEFAULT_BASE_URL).strip()
        self._token_path = (
            cfg.token_path.strip()
            if cfg.token_path and cfg.token_path.strip()
            else None
        )
        self._public_key = (cfg.public_key or DEFAULT_PUBLIC_KEY).strip()
        self._timeout = float(cfg.timeout)
        self._transport = cfg.transport
        self._clock: Callable[[], float] = cfg.clock or time.time

        self._validate_config()

        self._state_lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._session_id: str | None = None
        self._initialized: bool = False
        self._user_data: UserData | None = None
        self._app_data: AppData | None = None

    def _validate_config(self) -> None:
        if not self._name:
            raise InvalidConfigError("name is required")
        if not self._ownerid:
            raise InvalidConfigError("ownerid is required")
        if not self._version:
            raise InvalidConfigError("version is required")

        parsed = urllib.parse.urlparse(self._base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise InvalidConfigError(f"invalid base_url: {self._base_url!r}")

        if not self._public_key:
            raise InvalidConfigError("public_key must not be empty")
        if self._timeout <= 0:
            raise InvalidConfigError("timeout must be greater than 0")

    def __repr__(self) -> str:
        with self._state_lock:
            initialized = self._initialized and bool(self._session_id)
            authenticated = self._user_data is not None
        return (
            f"{self.__class__.__name__}("
            f"name={self._name!r}, "
            f"ownerid={self._ownerid!r}, "
            f"version={self._version!r}, "
            f"base_url={self._base_url!r}, "
            f"initialized={initialized!r}, "
            f"authenticated={authenticated!r})"
        )

    __str__ = __repr__

    # ------------------------------------------------------------------
    # Read-only configuration & state accessors
    # ------------------------------------------------------------------

    @property
    def name(self) -> str:
        """Configured EpicAuth application name."""
        return self._name

    @property
    def ownerid(self) -> str:
        """Configured EpicAuth Owner ID."""
        return self._ownerid

    @property
    def version(self) -> str:
        """Configured application version."""
        return self._version

    @property
    def base_url(self) -> str:
        """Configured EpicAuth API endpoint URL."""
        return self._base_url

    @property
    def is_initialized(self) -> bool:
        """Whether :meth:`init` has succeeded and an active session is held."""
        with self._state_lock:
            return self._initialized and bool(self._session_id)

    @property
    def is_authenticated(self) -> bool:
        """Whether a user is currently authenticated on this client."""
        with self._state_lock:
            return self._user_data is not None

    @property
    def user_data(self) -> UserData | None:
        """Immutable snapshot of the authenticated user's metadata, or ``None``."""
        with self._state_lock:
            return self._user_data

    @property
    def app_data(self) -> AppData | None:
        """Immutable snapshot of cached application statistics, or ``None``."""
        with self._state_lock:
            return self._app_data

    def get_hwid(self) -> str:
        """Return the hardware identifier (HWID) for the current machine."""
        return get_hwid()

    def check_init(self) -> None:
        """Raise :class:`~epicauth.NotInitializedError` unless initialized."""
        if not self.is_initialized:
            raise NotInitializedError()

    # ------------------------------------------------------------------
    # Session lifecycle & authentication
    # ------------------------------------------------------------------

    def init(self) -> EpicAuth:
        """Establish the EpicAuth session for this client.

        Must be called once before invoking any session-bound methods. Calling
        :meth:`init` on an already-initialized client raises
        :class:`~epicauth.AlreadyInitializedError`. Concurrent calls to
        :meth:`init` and :meth:`logout` are serialized internally.
        """
        with self._lifecycle_lock:
            if self.is_initialized:
                raise AlreadyInitializedError()

            params: dict[str, str] = {
                "type": "init",
                "ownerid": self._ownerid,
                "version": self._version,
                "name": self._name,
            }

            if self._hash_to_check is not None:
                params["hash"] = self._hash_to_check

            if self._token_path is not None:
                token = self._read_token_file(self._token_path)
                params["token"] = token
                params["thash"] = sha256_hex(token)

            resp = self._perform_request("init", params)

            message = self._to_str(resp.get("message"))
            if message == "invalidver":
                download = self._to_str(resp.get("download")) or None
                raise OutdatedVersionError(download_url=download)

            if not self._response_success(resp):
                raise ApiError(message or "init failed")

            sid = self._extract_session_id(resp)
            if not sid:
                raise ApiError("Server response missing sessionid")

            raw_app = self._extract_app_info(resp)
            built_app = self._build_app_data(raw_app) if raw_app is not None else None

            with self._state_lock:
                self._session_id = sid
                self._initialized = True
                if built_app is not None:
                    self._app_data = built_app

            return self

    def license(
        self,
        key: str,
        code: str | None = None,
        hwid: str | None = None,
    ) -> UserData:
        """Authenticate the current machine using a license key."""
        extra: dict[str, str] = {
            "key": str(key),
            "hwid": self._resolve_hwid(hwid),
        }
        if code is not None and str(code):
            extra["code"] = str(code)

        resp = self._session_request("license", extra)
        if not self._response_success(resp):
            raise ApiError(
                self._to_str(resp.get("message")) or "license verification failed"
            )
        return self._load_user_data(resp.get("info"))

    def login(
        self,
        username: str,
        password: str,
        code: str | None = None,
        hwid: str | None = None,
    ) -> UserData:
        """Authenticate an existing user with username and password."""
        extra: dict[str, str] = {
            "username": str(username),
            "pass": str(password),
            "hwid": self._resolve_hwid(hwid),
        }
        if code is not None and str(code):
            extra["code"] = str(code)

        resp = self._session_request("login", extra)
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "login failed")
        return self._load_user_data(resp.get("info"))

    def register(
        self,
        username: str,
        password: str,
        key: str,
        hwid: str | None = None,
    ) -> UserData:
        """Create a new user account with a license key."""
        extra: dict[str, str] = {
            "username": str(username),
            "pass": str(password),
            "key": str(key),
            "hwid": self._resolve_hwid(hwid),
        }

        resp = self._session_request("register", extra)
        if not self._response_success(resp):
            raise ApiError(
                self._to_str(resp.get("message")) or "registration failed"
            )
        return self._load_user_data(resp.get("info"))

    def upgrade(self, username: str, key: str) -> str:
        """Apply an unused license key to extend an existing user's subscription."""
        extra: dict[str, str] = {
            "username": str(username),
            "key": str(key),
        }

        resp = self._session_request("upgrade", extra)
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "upgrade failed")
        return (
            self._to_str(resp.get("message"))
            or "Restart the application to apply the changes."
        )

    def check(self) -> bool:
        """Verify that the current session is still active on the EpicAuth server."""
        resp = self._session_request("check")
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "check failed")
        return True

    def check_blacklist(self, hwid: str | None = None) -> bool:
        """Check whether the machine's HWID or IP is blacklisted.

        Returns ``False`` when clean; raises :class:`~epicauth.BlacklistedError`
        when blacklisted.
        """
        extra = {"hwid": self._resolve_hwid(hwid)}
        resp = self._session_request("checkblacklist", extra)
        # EpicAuth backend semantics:
        # - Blacklisted: success = true,  message = "Client is blacklisted"
        # - Clean:       success = false, message = "Client is not blacklisted"
        if self._response_success(resp):
            raise BlacklistedError(
                self._to_str(resp.get("message")) or "Client is blacklisted"
            )
        return False

    # ------------------------------------------------------------------
    # Variables, files, webhooks, logs, stats, chat, account
    # ------------------------------------------------------------------

    def var(self, name: str) -> str:
        """Retrieve a global server-side variable defined in the EpicAuth dashboard."""
        resp = self._session_request("var", {"varid": str(name)})
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "var error")
        return self._to_str(resp.get("message"))

    def get_var(self, name: str) -> str:
        """Retrieve a user-scoped variable for the authenticated user."""
        resp = self._session_request("getvar", {"var": str(name)})
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "getvar error")
        value = self._to_str(resp.get("response"))
        return value if value else self._to_str(resp.get("message"))

    def set_var(self, name: str, value: str) -> bool:
        """Create or update a user-scoped variable for the authenticated user."""
        resp = self._session_request(
            "setvar", {"varid": str(name), "data": str(value)}
        )
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "setvar error")
        return True

    def ban(self) -> bool:
        """Ban the currently authenticated user on the active session."""
        resp = self._session_request("ban")
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "ban error")
        return True

    def file(self, file_id: str) -> bytes:
        """Download a protected binary file by ID from EpicAuth storage."""
        resp = self._session_request("file", {"fileid": str(file_id)})
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "file error")
        return self._to_str(resp.get("contents")).encode("utf-8")

    def webhook(
        self,
        web_id: str,
        param: str = "",
        body: str = "",
        content_type: str = "",
    ) -> str:
        """Execute a server-configured webhook on the active session."""
        extra: dict[str, str] = {
            "webid": str(web_id),
            "params": str(param),
        }
        if body:
            extra["body"] = str(body)
        if content_type:
            extra["conttype"] = str(content_type)

        resp = self._session_request("webhook", extra)
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "webhook error")
        response_text = self._to_str(resp.get("response"))
        return response_text if response_text else self._to_str(resp.get("message"))

    def log(self, message: str) -> bool:
        """Send an audit log message to EpicAuth (or its configured webhook)."""
        extra = {
            "message": str(message),
            "pcuser": current_username(),
        }
        self._session_request("log", extra)
        return True

    def fetch_online(self) -> int | None:
        """Fetch the current number of online users, or ``None`` if omitted."""
        resp = self._session_request("fetchOnline")
        if not self._response_success(resp):
            return None

        users = resp.get("users")
        if isinstance(users, bool) or users is None:
            return None
        if isinstance(users, int):
            return users if users >= 0 else None
        if isinstance(users, str):
            text = users.strip()
            if text.isdigit():
                return int(text)
            return None
        if isinstance(users, list):
            return len(users)
        return None

    def fetch_stats(self) -> AppData:
        """Retrieve and cache aggregate application statistics."""
        resp = self._session_request("fetchStats")
        raw_app = self._extract_app_info(resp)
        if self._response_success(resp) and raw_app is not None:
            built_app = self._build_app_data(raw_app)
            with self._state_lock:
                self._app_data = built_app
            return built_app
        raise ApiError(self._to_str(resp.get("message")) or "failed to fetch stats")

    def chat_get(self, channel: str) -> tuple[ChatMessage, ...]:
        """Retrieve chat messages from the specified channel."""
        resp = self._session_request("chatget", {"channel": str(channel)})
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "chatget failed")

        raw_messages = resp.get("messages")
        if not isinstance(raw_messages, list):
            return ()

        return tuple(
            ChatMessage(
                author=self._to_str(msg.get("author")),
                message=self._to_str(msg.get("message")),
                timestamp=flex_int(msg.get("timestamp")),
            )
            for msg in raw_messages
            if isinstance(msg, dict)
        )

    def chat_send(self, channel: str, message: str) -> bool:
        """Send a message to the specified chat channel."""
        resp = self._session_request(
            "chatsend", {"channel": str(channel), "message": str(message)}
        )
        return self._response_success(resp)

    def change_username(self, new_username: str) -> bool:
        """Change the authenticated user's username on the server and cached state."""
        new_name = str(new_username)
        resp = self._session_request("changeUsername", {"newUsername": new_name})
        ok = self._response_success(resp)
        if ok:
            with self._state_lock:
                if self._user_data is not None:
                    self._user_data = UserData(
                        username=new_name,
                        ip=self._user_data.ip,
                        hwid=self._user_data.hwid,
                        expires=self._user_data.expires,
                        createdate=self._user_data.createdate,
                        lastlogin=self._user_data.lastlogin,
                        subscription=self._user_data.subscription,
                        subscriptions=self._user_data.subscriptions,
                    )
        return ok

    def logout(self) -> bool:
        """Terminate the active session on the server and clear local state.

        After :meth:`logout` completes, the client becomes uninitialized until
        :meth:`init` is called again.
        """
        with self._lifecycle_lock:
            try:
                resp = self._session_request("logout")
            finally:
                with self._state_lock:
                    self._session_id = None
                    self._user_data = None
                    self._initialized = False

            if not self._response_success(resp):
                raise ApiError(
                    self._to_str(resp.get("message")) or "logout failed"
                )
            return True

    def enable_2fa(self, code: str | None = None) -> TwoFactorData | None:
        """Initiate (when ``code`` is ``None``) or confirm (when ``code`` is set) 2FA."""
        extra: dict[str, str] = {}
        if code is not None and str(code):
            extra["code"] = str(code)

        resp = self._session_request("2faenable", extra)
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "2faenable failed")

        raw_tf = resp.get("2fa") or resp.get("twoFactor")
        if not isinstance(raw_tf, dict):
            return None

        return TwoFactorData(
            secret_code=self._to_str(raw_tf.get("secret_code")),
            qr_code=self._to_str(raw_tf.get("QRCode")),
        )

    def disable_2fa(self, code: str) -> bool:
        """Deactivate two-factor authentication using a valid verification code."""
        resp = self._session_request("2fadisable", {"code": str(code)})
        if not self._response_success(resp):
            raise ApiError(self._to_str(resp.get("message")) or "2fadisable failed")
        return True

    # ------------------------------------------------------------------
    # Legacy camelCase aliases (v1.x compatibility)
    # ------------------------------------------------------------------

    checkinit = check_init
    checkblacklist = check_blacklist
    getvar = get_var
    setvar = set_var
    fetchOnline = fetch_online
    fetchStats = fetch_stats
    chatGet = chat_get
    chatSend = chat_send
    changeUsername = change_username
    enable2fa = enable_2fa
    disable2fa = disable_2fa

    # ------------------------------------------------------------------
    # Internal transport, signature verification, and parsing
    # ------------------------------------------------------------------

    def _active_session_id(self) -> str:
        with self._state_lock:
            if not self._initialized or not self._session_id:
                raise NotInitializedError()
            return self._session_id

    def _session_request(
        self, request_type: str, extra: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        sid = self._active_session_id()
        params: dict[str, str] = {
            "type": request_type,
            "name": self._name,
            "ownerid": self._ownerid,
            "sessionid": sid,
        }
        if extra:
            for key, value in extra.items():
                params[str(key)] = str(value)
        return self._perform_request(request_type, params)

    def _perform_request(
        self, request_type: str, params: Mapping[str, str]
    ) -> dict[str, Any]:
        encoded_body = urllib.parse.urlencode(params).encode("utf-8")
        status_code, headers, raw_body = self._execute_http_post(encoded_body)

        if raw_body == b"EpicAuth_Invalid":
            raise InvalidApplicationError()

        if status_code < 200 or status_code >= 300:
            raise ApiError(f"HTTP {status_code}", status_code=status_code)

        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise NetworkError(f"Failed to decode response JSON: {exc}") from exc

        if not isinstance(parsed, dict):
            raise NetworkError(
                f"Unexpected JSON response type: {type(parsed).__name__}"
            )

        self._verify_response_signature(request_type, headers, raw_body)
        return parsed

    def _execute_http_post(
        self, encoded_body: bytes
    ) -> tuple[int, dict[str, str], bytes]:
        if self._transport is not None:
            try:
                status, raw_headers, body = self._transport(
                    self._base_url, encoded_body, self._timeout
                )
                normalized = {k.lower(): str(v) for k, v in raw_headers.items()}
                return int(status), normalized, bytes(body)
            except EpicAuthError:
                raise
            except Exception as exc:
                raise NetworkError(f"HTTP request failed: {exc}") from exc

        req = urllib.request.Request(
            self._base_url,
            data=encoded_body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": f"EpicAuth-Python-SDK/{__version__}",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                status_code = int(resp.status)
                headers = {k.lower(): v for k, v in resp.headers.items()}
                raw_body = resp.read()
                return status_code, headers, raw_body
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            raw_body = exc.read()
            return status_code, headers, raw_body
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise NetworkError(f"HTTP request failed: {exc}") from exc

    def _verify_response_signature(
        self, request_type: str, headers: Mapping[str, str], raw_body: bytes
    ) -> None:
        if request_type in _SIGNATURE_EXEMPT_TYPES:
            return

        sig_header = headers.get("x-signature-ed25519", "").strip()
        time_header = headers.get("x-signature-timestamp", "").strip()
        if not sig_header or not time_header:
            raise MissingSignatureHeadersError()

        try:
            server_ts = int(time_header)
        except ValueError:
            server_ts = None

        if server_ts is not None:
            now_ts = int(self._clock())
            diff = abs(server_ts - now_ts)
            if diff > MAX_CLOCK_DRIFT_SECONDS:
                raise ClockDesyncError(clock_diff=diff)

        message = time_header.encode("utf-8") + raw_body
        valid = verify_signature(self._public_key, sig_header, message)
        if not valid:
            raise SignatureVerificationError()

    def _load_user_data(self, info: Any) -> UserData:
        if (
            not isinstance(info, dict)
            or not isinstance(info.get("subscriptions"), list)
            or len(info["subscriptions"]) == 0
        ):
            raise MissingSubscriptionsError()

        subs = tuple(
            Subscription(
                subscription=self._to_str(s.get("subscription")),
                key=self._to_str(s.get("key")),
                expiry=self._to_str(s.get("expiry")),
                timeleft=flex_int(s.get("timeleft")),
                level=self._to_str(s.get("level")),
            )
            for s in info["subscriptions"]
            if isinstance(s, dict)
        )
        if not subs:
            raise MissingSubscriptionsError()

        first = subs[0]
        raw_hwid = info.get("hwid")
        hwid_val = "N/A" if raw_hwid is None else str(raw_hwid)

        snapshot = UserData(
            username=self._to_str(info.get("username")),
            ip=self._to_str(info.get("ip")),
            hwid=hwid_val,
            expires=flex_int(first.expiry),
            createdate=flex_int(info.get("createdate")),
            lastlogin=flex_int(info.get("lastlogin")),
            subscription=first.subscription,
            subscriptions=subs,
        )

        with self._state_lock:
            self._user_data = snapshot
        return snapshot

    def _build_app_data(self, raw_app: Mapping[str, Any]) -> AppData:
        return AppData(
            num_users=flex_uint(raw_app.get("numUsers")),
            num_keys=flex_uint(raw_app.get("numKeys")),
            app_ver=self._to_str(raw_app.get("version")),
            customer_panel=self._to_str(raw_app.get("customerPanelLink")),
            online_users=flex_uint(raw_app.get("numOnlineUsers")),
        )

    def _read_token_file(self, path: str) -> str:
        try:
            with open(path, encoding="utf-8") as handle:
                return handle.read().strip()
        except OSError as exc:
            raise InvalidConfigError(
                f"Failed to read token_path {path!r}: {exc}"
            ) from exc

    def _resolve_hwid(self, custom_hwid: str | None) -> str:
        if custom_hwid is not None and str(custom_hwid):
            return str(custom_hwid)
        return self.get_hwid()

    @staticmethod
    def _response_success(resp: Mapping[str, Any]) -> bool:
        if "success" in resp:
            return resp["success"] is True
        if "sucess" in resp:
            return resp["sucess"] is True
        return False

    @staticmethod
    def _extract_session_id(resp: Mapping[str, Any]) -> str:
        raw = resp.get("sessionid") or resp.get("sessionId") or ""
        return str(raw).strip()

    @staticmethod
    def _extract_app_info(resp: Mapping[str, Any]) -> Mapping[str, Any] | None:
        raw = resp.get("appinfo") or resp.get("appInfo")
        return raw if isinstance(raw, Mapping) else None

    @staticmethod
    def _to_str(value: Any) -> str:
        return "" if value is None else str(value)


Client = EpicAuth

__all__ = ["Client", "EpicAuth", "EpicAuthError"]
