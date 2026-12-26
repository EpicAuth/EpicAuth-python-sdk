"""Minimal license-key authentication example."""

from __future__ import annotations

import hashlib
import sys

from epicauth import EpicAuth, EpicAuthError


def get_checksum() -> str:
    """Return the MD5 hash of the current script for optional integrity checking."""
    md5_hash = hashlib.md5()
    with open(sys.argv[0], "rb") as handle:
        md5_hash.update(handle.read())
    return md5_hash.hexdigest()


# Copy these values directly from https://epicauth.cc/app
EpicAuthApp = EpicAuth(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    version="1.0",
    hash_to_check=get_checksum(),
)


def main() -> None:
    try:
        EpicAuthApp.init()
        key = input("Enter your license key: ").strip()
        user = EpicAuthApp.license(key)
        print(f"Authenticated as {user.username} (subscription: {user.subscription})")
        print(f"Session valid: {EpicAuthApp.check()}")
    except EpicAuthError as exc:
        print(f"Authentication failed: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
