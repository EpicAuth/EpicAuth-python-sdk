"""Minimal RFC 8032 Ed25519 keygen and signing helper for unit tests."""

from __future__ import annotations

import hashlib

from epicauth.crypto import _B, _L, _P, _point_mul


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    encoded = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        encoded[31] |= 0x80
    return bytes(encoded)


def keypair_from_seed(seed: bytes) -> tuple[bytes, str]:
    """Derive ``(seed, public_key_hex)`` from a 32-byte seed."""
    assert len(seed) == 32
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _encode_point(_point_mul(a, _B))
    return seed, pub.hex()


def sign_ed25519(seed: bytes, message: bytes) -> str:
    """Sign ``message`` with a 32-byte Ed25519 seed and return hex signature."""
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = digest[32:]
    pub = _encode_point(_point_mul(a, _B))

    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_encoded = _encode_point(_point_mul(r, _B))
    k = int.from_bytes(hashlib.sha512(r_encoded + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return (r_encoded + s.to_bytes(32, "little")).hex()
