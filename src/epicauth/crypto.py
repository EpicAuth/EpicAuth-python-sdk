"""Cryptographic primitives: SHA-256 and pure-Python RFC 8032 Ed25519 verification."""

from __future__ import annotations

import hashlib

from .errors import SignatureVerificationError

# Official EpicAuth API v1.3 endpoint.
DEFAULT_BASE_URL = "https://epicauth.cc/api/1.3/"

# Official EpicAuth Ed25519 public key (hex-encoded).
DEFAULT_PUBLIC_KEY = "95b38710f40927b16528a073b87d942e03bd4578d49963a19ebae177945f89ac"

# Maximum allowed drift (seconds) between server timestamp and local UTC time.
MAX_CLOCK_DRIFT_SECONDS = 25

_ED25519_PUBLIC_KEY_SIZE = 32
_ED25519_SIGNATURE_SIZE = 64

# RFC 8032 Ed25519 curve constants
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(
    scalar: int, point: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    acc = _IDENTITY
    addend = point
    s = scalar
    while s > 0:
        if s & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        s >>= 1
    return acc


def _point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    if (x1 * z2 - x2 * z1) % _P != 0:
        return False
    if (y1 * z2 - y2 * z1) % _P != 0:
        return False
    return True


def _decode_point(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = data[31] >> 7
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = (x * _I) % _P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def sha256_hex(data: str | bytes) -> str:
    """Return the lowercase hex-encoded SHA-256 digest of ``data``."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _decode_hex(hex_str: str, label: str) -> bytes:
    cleaned = hex_str.strip()
    if not cleaned:
        raise SignatureVerificationError(f"Failed to decode {label} hex")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise SignatureVerificationError(f"Failed to decode {label} hex") from exc


def verify_signature(
    public_key_hex: str, signature_hex: str, message: bytes
) -> bool:
    """Verify an RFC 8032 Ed25519 signature over ``message``.

    Raises :class:`~epicauth.SignatureVerificationError` if the public key or
    signature hex is malformed or has an invalid byte length. Returns ``False``
    if the cryptographic verification check does not match.
    """
    pub_bytes = _decode_hex(public_key_hex, "public key")
    if len(pub_bytes) != _ED25519_PUBLIC_KEY_SIZE:
        raise SignatureVerificationError(
            f"Invalid public key length: got {len(pub_bytes)}, want {_ED25519_PUBLIC_KEY_SIZE}"
        )

    sig_bytes = _decode_hex(signature_hex, "signature")
    if len(sig_bytes) != _ED25519_SIGNATURE_SIZE:
        raise SignatureVerificationError(
            f"Invalid signature length: got {len(sig_bytes)}, want {_ED25519_SIGNATURE_SIZE}"
        )

    point_a = _decode_point(pub_bytes)
    if point_a is None:
        return False

    r_bytes = sig_bytes[:32]
    point_r = _decode_point(r_bytes)
    if point_r is None:
        return False

    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _L:
        return False

    h = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little") % _L

    lhs = _point_mul(s, _B)
    rhs = _point_add(point_r, _point_mul(h, point_a))
    return _point_equal(lhs, rhs)


__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_PUBLIC_KEY",
    "MAX_CLOCK_DRIFT_SECONDS",
    "sha256_hex",
    "verify_signature",
]
