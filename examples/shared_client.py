"""Sharing one initialized EpicAuth client safely across multiple threads."""

from __future__ import annotations

import hashlib
import sys
import threading

from epicauth import EpicAuth


def get_checksum() -> str:
    """Return the MD5 hash of the current script for optional integrity checking."""
    md5_hash = hashlib.md5()
    with open(sys.argv[0], "rb") as handle:
        md5_hash.update(handle.read())
    return md5_hash.hexdigest()


# Construct ONCE using the snippet from https://epicauth.cc/app, init ONCE, and reuse across threads
EpicAuthApp = EpicAuth(
    name="YOUR_APP_NAME",
    ownerid="YOUR_OWNER_ID",
    version="1.0",
    hash_to_check=get_checksum(),
)


def main() -> None:
    EpicAuthApp.init()
    key = input("Enter your license key: ").strip()
    EpicAuthApp.license(key)

    def worker(worker_id: int) -> None:
        ok = EpicAuthApp.check()
        user = EpicAuthApp.user_data
        username = user.username if user else "unknown"
        print(f"[worker-{worker_id}] check={ok} user={username}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    EpicAuthApp.logout()


if __name__ == "__main__":
    main()
