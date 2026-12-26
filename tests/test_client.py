"""Comprehensive tests for EpicAuth client lifecycle, API v1.3 parity, security, and concurrency."""

from __future__ import annotations

import dataclasses
import http.server
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from collections.abc import Callable
from typing import Any

from epicauth import (
    AlreadyInitializedError,
    ApiError,
    AppData,
    BlacklistedError,
    Client,
    ClientConfig,
    ClockDesyncError,
    EpicAuth,
    InvalidApplicationError,
    InvalidConfigError,
    MissingSignatureHeadersError,
    MissingSubscriptionsError,
    NetworkError,
    NotInitializedError,
    OutdatedVersionError,
    SignatureVerificationError,
    UserData,
    sha256_hex,
)

from ._ed25519_test_helper import keypair_from_seed, sign_ed25519

FIXED_NOW = 1_700_000_000.0
TEST_SEED, TEST_PUB_HEX = keypair_from_seed(b"epicauth-python-sdk-test-seed-01")


def signed_response(
    payload: dict[str, Any] | bytes,
    *,
    status: int = 200,
    timestamp: int | str | None = int(FIXED_NOW),
    seed: bytes = TEST_SEED,
    include_signature: bool = True,
    tamper_signature: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    body = (
        payload
        if isinstance(payload, bytes)
        else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    )
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if include_signature and timestamp is not None:
        ts_str = str(timestamp)
        sig = sign_ed25519(seed, ts_str.encode("utf-8") + body)
        if tamper_signature:
            sig = ("00" if not sig.startswith("00") else "ff") + sig[2:]
        headers["x-signature-timestamp"] = ts_str
        headers["x-signature-ed25519"] = sig
    return status, headers, body


def sample_user_info(**overrides: Any) -> dict[str, Any]:
    info: dict[str, Any] = {
        "username": "alice",
        "ip": "127.0.0.1",
        "hwid": "HWID-123",
        "createdate": "1690000000",
        "lastlogin": 1700000000,
        "subscriptions": [
            {
                "subscription": "pro",
                "key": "KEY-PRO-1",
                "expiry": "1790000000",
                "timeleft": "90000000",
                "level": "2",
            }
        ],
    }
    info.update(overrides)
    return info


class TestConfigAndRedaction(unittest.TestCase):
    def test_config_validation(self) -> None:
        with self.assertRaises(InvalidConfigError):
            EpicAuth(name="", ownerid="owner12345", version="1.0.0")
        with self.assertRaises(InvalidConfigError):
            EpicAuth(name="App", ownerid="   ", version="1.0.0")
        with self.assertRaises(InvalidConfigError):
            EpicAuth(name="App", ownerid="owner12345", version="")
        with self.assertRaises(InvalidConfigError):
            EpicAuth(
                name="App",
                ownerid="owner12345",
                version="1.0.0",
                base_url="ftp://invalid.example",
            )
        with self.assertRaises(InvalidConfigError):
            EpicAuth(name="App", ownerid="owner12345", version="1.0.0", timeout=0)

    def test_client_alias_and_config_object(self) -> None:
        self.assertIs(Client, EpicAuth)
        cfg = ClientConfig(
            name="MyApp",
            ownerid="owner12345",
            version="1.0.0",
            public_key=TEST_PUB_HEX,
        )
        c1 = EpicAuth(cfg)
        c2 = EpicAuth(config=cfg)
        self.assertEqual(c1.name, "MyApp")
        self.assertEqual(c2.ownerid, "owner12345")

    def test_repr_and_str_redact_session_id(self) -> None:
        secret_sid = "super-secret-session-id-999999"

        def transport(
            url: str, body: bytes, timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            return signed_response({"success": True, "sessionid": secret_sid})

        client = EpicAuth(
            name="MyApp",
            ownerid="owner12345",
            version="1.0.0",
            public_key=TEST_PUB_HEX,
            transport=transport,
            clock=lambda: FIXED_NOW,
        )
        self.assertIn("initialized=False", repr(client))
        client.init()
        rendered = repr(client)
        self.assertIn("initialized=True", rendered)
        self.assertIn("authenticated=False", rendered)
        self.assertNotIn(secret_sid, rendered)
        self.assertNotIn(secret_sid, str(client))


class TestLifecycleAndParity(unittest.TestCase):
    def _make_client(
        self,
        handler: Callable[[dict[str, str]], tuple[int, dict[str, str], bytes]],
        **kwargs: Any,
    ) -> tuple[EpicAuth, list[dict[str, str]]]:
        recorded: list[dict[str, str]] = []

        def transport(
            url: str, body: bytes, timeout: float
        ) -> tuple[int, dict[str, str], bytes]:
            parsed = {
                k: v[0]
                for k, v in urllib.parse.parse_qs(
                    body.decode("utf-8"), keep_blank_values=True
                ).items()
            }
            recorded.append(parsed)
            return handler(parsed)

        client = EpicAuth(
            name=kwargs.pop("name", "MyApp"),
            ownerid=kwargs.pop("ownerid", "owner12345"),
            version=kwargs.pop("version", "1.0.0"),
            public_key=kwargs.pop("public_key", TEST_PUB_HEX),
            transport=transport,
            clock=kwargs.pop("clock", lambda: FIXED_NOW),
            **kwargs,
        )
        return client, recorded

    def test_requires_init_before_session_calls(self) -> None:
        client, _ = self._make_client(lambda p: signed_response({"success": True}))
        self.assertFalse(client.is_initialized)
        with self.assertRaises(NotInitializedError):
            client.check_init()
        with self.assertRaises(NotInitializedError):
            client.check()
        with self.assertRaises(NotInitializedError):
            client.license("KEY-1")

    def test_init_token_path_hash_and_double_init_guard(self) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as tf:
            tf.write("  my-secret-token  \n")
            token_path = tf.name

        try:
            client, recorded = self._make_client(
                lambda p: signed_response(
                    {
                        "success": True,
                        "sessionid": "sid-abc",
                        "appinfo": {
                            "numUsers": "42",
                            "numKeys": 100,
                            "numOnlineUsers": "N/A",
                            "version": "1.0.0",
                            "customerPanelLink": "https://epicauth.cc/panel/test",
                        },
                    }
                ),
                hash_to_check="deadbeef",
                token_path=token_path,
            )

            self.assertIs(client.init(), client)
            self.assertTrue(client.is_initialized)
            self.assertEqual(recorded[0]["type"], "init")
            self.assertEqual(recorded[0]["hash"], "deadbeef")
            self.assertEqual(recorded[0]["token"], "my-secret-token")
            self.assertEqual(recorded[0]["thash"], sha256_hex("my-secret-token"))

            app = client.app_data
            self.assertIsInstance(app, AppData)
            assert app is not None
            self.assertEqual(app.num_users, 42)
            self.assertEqual(app.num_keys, 100)
            self.assertEqual(app.online_users, 0)
            self.assertEqual(app.app_ver, "1.0.0")

            with self.assertRaises(AlreadyInitializedError):
                client.init()
        finally:
            os.unlink(token_path)

    def test_init_error_conditions(self) -> None:
        c_invalid, _ = self._make_client(
            lambda p: signed_response(b"EpicAuth_Invalid", include_signature=False)
        )
        with self.assertRaises(InvalidApplicationError):
            c_invalid.init()

        c_outdated, _ = self._make_client(
            lambda p: signed_response(
                {
                    "success": False,
                    "message": "invalidver",
                    "download": "https://example.com/update.exe",
                }
            )
        )
        with self.assertRaises(OutdatedVersionError) as ctx:
            c_outdated.init()
        self.assertEqual(ctx.exception.download_url, "https://example.com/update.exe")

        c_http, _ = self._make_client(
            lambda p: signed_response(b"Internal Error", status=502, include_signature=False)
        )
        with self.assertRaises(ApiError) as api_ctx:
            c_http.init()
        self.assertEqual(api_ctx.exception.status_code, 502)

        c_bad_json, _ = self._make_client(
            lambda p: signed_response(b"{not-json", include_signature=False)
        )
        with self.assertRaises(NetworkError):
            c_bad_json.init()

    def test_signature_and_anti_replay_checks(self) -> None:
        # Missing headers
        c_missing, _ = self._make_client(
            lambda p: signed_response(
                {"success": True, "sessionid": "sid"}, include_signature=False
            )
        )
        with self.assertRaises(MissingSignatureHeadersError):
            c_missing.init()

        # Clock drift > 25s (past)
        c_past, _ = self._make_client(
            lambda p: signed_response(
                {"success": True, "sessionid": "sid"},
                timestamp=int(FIXED_NOW) - 26,
            )
        )
        with self.assertRaises(ClockDesyncError) as past_ctx:
            c_past.init()
        self.assertEqual(past_ctx.exception.clock_diff, 26)

        # Clock drift > 25s (future)
        c_future, _ = self._make_client(
            lambda p: signed_response(
                {"success": True, "sessionid": "sid"},
                timestamp=int(FIXED_NOW) + 40,
            )
        )
        with self.assertRaises(ClockDesyncError) as future_ctx:
            c_future.init()
        self.assertEqual(future_ctx.exception.clock_diff, 40)

        # Tampered signature
        c_tampered, _ = self._make_client(
            lambda p: signed_response(
                {"success": True, "sessionid": "sid"}, tamper_signature=True
            )
        )
        with self.assertRaises(SignatureVerificationError):
            c_tampered.init()

    def test_all_api_v1_3_endpoints_and_session_continuity(self) -> None:
        def handler(params: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
            req_type = params["type"]
            if req_type == "init":
                return signed_response({"success": True, "sessionid": "sess-001"})
            if req_type in {"license", "login", "register"}:
                return signed_response({"success": True, "info": sample_user_info()})
            if req_type == "upgrade":
                return signed_response({"success": True, "message": "Upgraded!"})
            if req_type == "check":
                return signed_response({"success": True, "message": "Session valid"})
            if req_type == "checkblacklist":
                if params.get("hwid") == "BAD-HWID":
                    return signed_response(
                        {"success": True, "message": "Client is blacklisted"}
                    )
                return signed_response(
                    {"success": False, "message": "Client is not blacklisted"}
                )
            if req_type == "var":
                return signed_response({"success": True, "message": "global-val"})
            if req_type == "getvar":
                return signed_response({"success": True, "response": "user-val"})
            if req_type == "setvar":
                return signed_response({"success": True, "message": "Updated"})
            if req_type == "ban":
                return signed_response({"success": True, "message": "Banned"})
            if req_type == "file":
                # Signature-exempt
                return signed_response(
                    {"success": True, "contents": "binary-payload"},
                    include_signature=False,
                )
            if req_type == "webhook":
                return signed_response({"success": True, "response": "hook-ok"})
            if req_type == "log":
                # Signature-exempt
                return signed_response({"success": True}, include_signature=False)
            if req_type == "fetchOnline":
                return signed_response({"success": True, "users": "17"})
            if req_type == "fetchStats":
                return signed_response(
                    {
                        "success": True,
                        "appInfo": {
                            "numUsers": "500",
                            "numKeys": "1200",
                            "numOnlineUsers": 17,
                            "version": "1.0.0",
                            "customerPanelLink": "https://epicauth.cc/panel/app",
                        },
                    }
                )
            if req_type == "chatget":
                return signed_response(
                    {
                        "success": True,
                        "messages": [
                            {"author": "bob", "message": "hi", "timestamp": "1700000100"}
                        ],
                    }
                )
            if req_type == "chatsend":
                return signed_response({"success": True})
            if req_type == "changeUsername":
                return signed_response({"success": True})
            if req_type == "2faenable":
                # Signature-exempt
                if "code" not in params:
                    return signed_response(
                        {
                            "success": True,
                            "2fa": {
                                "secret_code": "JBSWY3DPEHPK3PXP",
                                "QRCode": "otpauth://totp/EpicAuth:alice",
                            },
                        },
                        include_signature=False,
                    )
                return signed_response({"success": True}, include_signature=False)
            if req_type == "2fadisable":
                # Signature-exempt
                return signed_response({"success": True}, include_signature=False)
            if req_type == "logout":
                return signed_response({"success": True, "message": "Logged out"})
            raise AssertionError(f"Unexpected request type: {req_type}")

        client, recorded = self._make_client(handler)
        client.init()

        # License + snapshot immutability
        user = client.license("KEY-PRO-1", code="123456", hwid="CUSTOM-HWID")
        self.assertIsInstance(user, UserData)
        self.assertEqual(user.username, "alice")
        self.assertEqual(user.expires, 1790000000)
        self.assertEqual(client.user_data, user)
        self.assertTrue(client.is_authenticated)

        with self.assertRaises(dataclasses.FrozenInstanceError):
            user.username = "mutated"  # type: ignore[misc]
        self.assertIsInstance(user.subscriptions, tuple)

        # Login / register / upgrade
        client.login("alice", "secret", code="654321", hwid="CUSTOM-HWID")
        client.register("alice", "secret", "KEY-PRO-1", hwid="CUSTOM-HWID")
        self.assertEqual(client.upgrade("alice", "KEY-UPGRADE"), "Upgraded!")

        # Check & blacklist
        self.assertTrue(client.check())
        self.assertFalse(client.check_blacklist(hwid="CLEAN-HWID"))
        with self.assertRaises(BlacklistedError):
            client.check_blacklist(hwid="BAD-HWID")

        # Vars, ban, file, webhook, log
        self.assertEqual(client.var("announcement"), "global-val")
        self.assertEqual(client.get_var("theme"), "user-val")
        self.assertTrue(client.set_var("theme", "dark"))
        self.assertTrue(client.ban())
        self.assertEqual(client.file("file-1"), b"binary-payload")
        self.assertEqual(
            client.webhook("hook-1", param="?a=1", body="{}", content_type="application/json"),
            "hook-ok",
        )
        self.assertTrue(client.log("audit event"))

        # Online, stats, chat, username change
        self.assertEqual(client.fetch_online(), 17)
        stats = client.fetch_stats()
        self.assertEqual(stats.num_users, 500)
        self.assertEqual(stats.online_users, 17)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            stats.num_users = 0  # type: ignore[misc]

        messages = client.chat_get("general")
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0].author, "bob")
        self.assertEqual(messages[0].timestamp, 1700000100)
        self.assertTrue(client.chat_send("general", "hello"))

        self.assertTrue(client.change_username("alice_new"))
        assert client.user_data is not None
        self.assertEqual(client.user_data.username, "alice_new")

        # 2FA enable (2-step) and disable
        tf = client.enable_2fa()
        assert tf is not None
        self.assertEqual(tf.secret_code, "JBSWY3DPEHPK3PXP")
        self.assertIsNone(client.enable_2fa(code="123456"))
        self.assertTrue(client.disable_2fa("123456"))

        # Every non-init request carried sessionid == "sess-001"
        for req in recorded[1:]:
            self.assertEqual(req["sessionid"], "sess-001")

        # Logout clears state and allows re-init
        self.assertTrue(client.logout())
        self.assertFalse(client.is_initialized)
        self.assertFalse(client.is_authenticated)
        self.assertIsNone(client.user_data)
        client.init()
        self.assertTrue(client.is_initialized)

    def test_resilient_legacy_and_malformed_payloads(self) -> None:
        # Handle "sucess" typo, "sessionId" camelCase, "N/A" numbers, null hwid
        def handler(params: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
            if params["type"] == "init":
                return signed_response({"sucess": True, "sessionId": "sid-camel"})
            if params["type"] == "license":
                return signed_response(
                    {
                        "sucess": True,
                        "info": {
                            "username": "legacy",
                            "ip": "1.2.3.4",
                            "hwid": None,
                            "createdate": "N/A",
                            "lastlogin": None,
                            "subscriptions": [
                                {
                                    "subscription": "basic",
                                    "key": "K",
                                    "expiry": "N/A",
                                    "timeleft": "123.9",
                                    "level": "1",
                                }
                            ],
                        },
                    }
                )
            if params["type"] == "fetchOnline":
                return signed_response(
                    {"success": True, "users": [{"credential": "a"}, {"credential": "b"}]}
                )
            if params["type"] == "login":
                return signed_response({"success": True, "info": {"username": "nosubs"}})
            return signed_response({"success": True})

        client, _ = self._make_client(handler)
        client.init()
        user = client.license("K")
        self.assertEqual(user.hwid, "N/A")
        self.assertEqual(user.createdate, 0)
        self.assertEqual(user.lastlogin, 0)
        self.assertEqual(user.expires, 0)
        self.assertEqual(user.subscriptions[0].timeleft, 123)
        self.assertEqual(client.fetch_online(), 2)

        with self.assertRaises(MissingSubscriptionsError):
            client.login("nosubs", "pw")


class TestLocalHTTPServerAndConcurrency(unittest.TestCase):
    def test_real_http_transport_and_thread_safety(self) -> None:
        init_count = 0
        count_lock = threading.Lock()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                nonlocal init_count
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                params = {
                    k: v[0]
                    for k, v in urllib.parse.parse_qs(
                        raw, keep_blank_values=True
                    ).items()
                }
                req_type = params.get("type", "")
                if req_type == "init":
                    with count_lock:
                        init_count += 1
                    status, headers, body = signed_response(
                        {"success": True, "sessionid": "live-http-sid"}
                    )
                elif req_type == "check":
                    ok = params.get("sessionid") == "live-http-sid"
                    status, headers, body = signed_response({"success": ok})
                elif req_type == "var":
                    status, headers, body = signed_response(
                        {"success": True, "message": f"val:{params.get('varid')}"}
                    )
                else:
                    status, headers, body = signed_response({"success": True})

                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        class LocalServer(http.server.ThreadingHTTPServer):
            request_queue_size = 64
            allow_reuse_address = True

        server = LocalServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

        try:
            client = EpicAuth(
                name="LiveApp",
                ownerid="owner12345",
                version="1.0.0",
                base_url=f"http://127.0.0.1:{port}/api/1.3/",
                public_key=TEST_PUB_HEX,
                clock=lambda: FIXED_NOW,
            )

            # 10 concurrent init() calls -> exactly 1 succeeds, 9 get AlreadyInitializedError
            init_results: list[str] = []
            init_lock = threading.Lock()
            barrier = threading.Barrier(10)

            def try_init() -> None:
                barrier.wait()
                try:
                    client.init()
                    with init_lock:
                        init_results.append("ok")
                except AlreadyInitializedError:
                    with init_lock:
                        init_results.append("already")

            threads = [threading.Thread(target=try_init) for _ in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(init_count, 1)
            self.assertEqual(init_results.count("ok"), 1)
            self.assertEqual(init_results.count("already"), 9)

            # 16 concurrent session requests sharing the single client instance
            errors: list[Exception] = []

            def worker(idx: int) -> None:
                try:
                    self.assertTrue(client.check())
                    self.assertEqual(client.var(f"k{idx}"), f"val:k{idx}")
                except Exception as exc:
                    errors.append(exc)

            workers = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
            for w in workers:
                w.start()
            for w in workers:
                w.join()

            self.assertEqual(errors, [])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
