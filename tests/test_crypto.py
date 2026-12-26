"""Tests for cryptographic primitives and RFC 8032 Ed25519 verification."""

from __future__ import annotations

import unittest

from epicauth.crypto import sha256_hex, verify_signature
from epicauth.errors import SignatureVerificationError

from ._ed25519_test_helper import keypair_from_seed, sign_ed25519


class TestCrypto(unittest.TestCase):
    def test_sha256_hex(self) -> None:
        self.assertEqual(
            sha256_hex("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )
        self.assertEqual(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )

    def test_rfc8032_test_vector_1_empty_message(self) -> None:
        pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        sig = (
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertTrue(verify_signature(pub, sig, b""))
        self.assertFalse(verify_signature(pub, sig, b"tampered"))

    def test_rfc8032_test_vector_2_one_byte(self) -> None:
        pub = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        sig = (
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        self.assertTrue(verify_signature(pub, sig, bytes.fromhex("72")))
        self.assertFalse(verify_signature(pub, sig, bytes.fromhex("73")))

    def test_rfc8032_test_vector_3_two_bytes(self) -> None:
        pub = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        sig = (
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        )
        self.assertTrue(verify_signature(pub, sig, bytes.fromhex("af82")))

    def test_roundtrip_sign_and_verify(self) -> None:
        seed, pub_hex = keypair_from_seed(bytes(range(32)))
        msg = b'1700000000{"success":true,"sessionid":"sess-123"}'
        sig_hex = sign_ed25519(seed, msg)
        self.assertTrue(verify_signature(pub_hex, sig_hex, msg))
        self.assertFalse(verify_signature(pub_hex, sig_hex, msg + b"x"))

    def test_invalid_hex_and_lengths_raise(self) -> None:
        with self.assertRaises(SignatureVerificationError):
            verify_signature("not-hex", "00" * 64, b"msg")
        with self.assertRaises(SignatureVerificationError):
            verify_signature("00" * 16, "00" * 64, b"msg")
        with self.assertRaises(SignatureVerificationError):
            verify_signature("00" * 32, "00" * 10, b"msg")
        with self.assertRaises(SignatureVerificationError):
            verify_signature("", "00" * 64, b"msg")


if __name__ == "__main__":
    unittest.main()
