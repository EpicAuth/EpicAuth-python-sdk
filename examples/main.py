"""Interactive console example for the EpicAuth Python SDK."""

from __future__ import annotations

import getpass
import hashlib
import sys

from epicauth import EpicAuth, EpicAuthError, OutdatedVersionError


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
        # 1. Initialize once at startup
        EpicAuthApp.init()

        print("1. Login")
        print("2. Register")
        print("3. Upgrade")
        print("4. License Key Only")
        choice = input("Select option: ").strip()

        if choice == "1":
            username = input("Username: ").strip()
            password = getpass.getpass("Password: ")
            code = input("2FA Code (optional): ").strip() or None
            user = EpicAuthApp.login(username=username, password=password, code=code)
            print(f"\nLogged in as {user.username} ({user.subscription})")
        elif choice == "2":
            username = input("Username: ").strip()
            password = getpass.getpass("Password: ")
            key = input("License Key: ").strip()
            user = EpicAuthApp.register(username=username, password=password, key=key)
            print(f"\nRegistered {user.username} ({user.subscription})")
        elif choice == "3":
            username = input("Username: ").strip()
            key = input("License Key: ").strip()
            msg = EpicAuthApp.upgrade(username=username, key=key)
            print(f"\nUpgrade status: {msg}")
            return
        elif choice == "4":
            key = input("License Key: ").strip()
            code = input("2FA Code (optional): ").strip() or None
            user = EpicAuthApp.license(key=key, code=code)
            print(f"\nAuthenticated as {user.username} ({user.subscription})")
        else:
            print("Invalid option.", file=sys.stderr)
            sys.exit(1)

        stats = EpicAuthApp.fetch_stats()
        print(
            f"App v{stats.app_ver} | Users: {stats.num_users} | "
            f"Online: {stats.online_users} | Keys: {stats.num_keys}"
        )

        EpicAuthApp.logout()
    except OutdatedVersionError as exc:
        print(f"Update required: {exc}", file=sys.stderr)
        if exc.download_url:
            print(f"Download URL: {exc.download_url}", file=sys.stderr)
        sys.exit(1)
    except EpicAuthError as exc:
        print(f"EpicAuth error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
