"""Exercise subscription-level administration against a disposable coordinator."""

import argparse
import contextlib
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
from urllib.error import HTTPError

from run import executable, start_exit


def verify(bins):
    with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as stack:
        root = Path(temp) / "exit"
        _, legacy, api = start_exit(root, bins, stack, request_timeout=20)
        scope = api("/v1/subscription/me", token=legacy)["id"]
        auth = executable(bins, "garlic-auth")

        def add_user(name, role):
            password = secrets.token_urlsafe(24)
            subprocess.run([auth, "users", "add", root / "users.json", name, "--password-stdin"],
                           input=password, text=True, check=True, stdout=subprocess.DEVNULL)
            if role == "admin":
                subprocess.run([auth, "users", "role", root / "users.json", name, "admin"],
                               check=True, stdout=subprocess.DEVNULL)
            return api("/v1/auth/login", {"username": name, "password": password})["token"]

        admin = add_user("operator", "admin")
        other = add_user("second", "client")
        identity = api("/v1/auth/me", token=other)["principal"]["user_id"]
        with contextlib.closing(sqlite3.connect(root / "subscriptions.sqlite")) as db, db:
            db.execute("INSERT INTO account_aliases VALUES(?,?,'second')", (identity, scope))

        def change(action, value=None, token=admin):
            return api("/v1/auth/users", {"action": action, "username": scope, "subscription": value}, token)

        def forbidden(call):
            try:
                call()
            except HTTPError as error:
                assert error.code in (401, 403), error.code
            else:
                raise AssertionError("unauthorized operation succeeded")

        forbidden(lambda: change("premium", "20", legacy))
        forbidden(lambda: change("group_key", token=legacy))
        key = change("group_key")["token"]
        assert key == change("group_key")["token"]
        visible = [row for row in change("premium", "20")["users"] if row.get("subscription_id") == scope]
        assert all(row["premium_gb"] == 20 for row in visible)
        for token in (legacy, other):
            assert api("/v1/subscription/me", token=token)["premium_gb"] == 20
        change("group_disable")
        for token in (legacy, other, key):
            forbidden(lambda: api("/v1/auth/device/claim", {}, token))
        change("group_enable")
        for token in (legacy, other, key):
            assert api("/v1/subscription/me", token=token)["id"] == scope
        change("premium", "0")
        assert "premium_gb" not in api("/v1/subscription/me", token=legacy)
        print("PASS two aliases, canonical key, admin-only controls and preserved keys after reactivation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bins", type=Path)
    verify(parser.parse_args().bins.resolve())
