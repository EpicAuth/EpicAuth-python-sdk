"""Cross-platform hardware identifier (HWID) and username resolution."""

from __future__ import annotations

import getpass
import os
import platform
import socket
import subprocess
import sys

from .crypto import sha256_hex

_CREATE_NO_WINDOW = 0x08000000


def current_username() -> str:
    """Return the current OS username, falling back to ``"unknown_user"``."""
    for env_key in ("USERNAME", "USER"):
        value = os.environ.get(env_key, "").strip()
        if value:
            return value
    try:
        user = getpass.getuser().strip()
        if user:
            return user
    except Exception:
        pass
    return "unknown_user"


def _windows_hwid() -> str | None:
    # 1. Primary: Native winreg lookup (zero dependencies, no console flash).
    if sys.platform == "win32":
        try:
            import winreg

            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                access,
            ) as key:
                value, _ = winreg.QueryValueEx(key, "MachineGuid")
                guid = str(value).strip()
                if guid:
                    return guid
        except Exception:
            pass

    # 2. Fallback: reg query without flashing a console window.
    try:
        proc = subprocess.run(
            [
                "reg",
                "query",
                r"HKLM\SOFTWARE\Microsoft\Cryptography",
                "/v",
                "MachineGuid",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "MachineGuid" in line:
                    parts = line.split()
                    if len(parts) >= 3 and parts[2].strip():
                        return parts[2].strip()
    except Exception:
        pass

    # 3. Fallback: Windows user SID via whoami /user.
    try:
        proc = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = [p.strip().strip('"') for p in line.split(",")]
                if len(parts) >= 2 and len(parts[1]) > 10:
                    return parts[1]
    except Exception:
        pass

    return None


def _linux_hwid() -> str | None:
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, encoding="utf-8") as handle:
                machine_id = handle.read().strip()
                if len(machine_id) > 10:
                    return machine_id
        except OSError:
            continue
    return None


def _macos_hwid() -> str | None:
    try:
        proc = subprocess.run(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "IOPlatformSerialNumber" in line and "=" in line:
                    _, raw = line.split("=", 1)
                    serial = raw.replace('"', "").strip()
                    if serial:
                        return serial
    except Exception:
        pass
    return None


def _fallback_hwid() -> str:
    try:
        hostname = socket.gethostname().strip()
    except Exception:
        hostname = ""
    if not hostname:
        hostname = (
            os.environ.get("COMPUTERNAME")
            or os.environ.get("HOSTNAME")
            or "unknown_host"
        )
    payload = f"{hostname}|{current_username()}|{platform.system()}|{platform.machine()}"
    return sha256_hex(payload)[:32]


def get_hwid() -> str:
    """Return a stable hardware identifier (HWID) for the current machine.

    - **Windows**: Reads ``HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid``
      via ``winreg`` (with ``reg query`` / ``whoami`` fallbacks).
    - **Linux**: Reads ``/etc/machine-id`` (or ``/var/lib/dbus/machine-id``).
    - **macOS**: Queries ``IOPlatformSerialNumber`` via ``ioreg``.
    - **Fallback**: Deterministic 32-character SHA-256 machine fingerprint.
    """
    system = platform.system()
    platform_id: str | None = None
    if system == "Windows":
        platform_id = _windows_hwid()
    elif system == "Linux":
        platform_id = _linux_hwid()
    elif system == "Darwin":
        platform_id = _macos_hwid()

    if platform_id:
        return platform_id
    return _fallback_hwid()


__all__ = ["current_username", "get_hwid"]
