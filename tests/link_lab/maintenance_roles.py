"""Verify administrative writes and subscriber reads against a disposable running coordinator."""
import argparse
import contextlib
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import uuid
from urllib.error import HTTPError

from run import executable, start_exit


def check_systemd(request, admin):
    unit = f"garlic-stand-{uuid.uuid4().hex}.service"
    query = ["systemctl", "--user", "show", unit, "--property=ActiveState", "--value"]
    def inventory():
        rows = request("/v1/infra/services", token=admin)["services"]
        return [r["state"] for r in rows if r["name"] == unit and r["source"] == "user"]
    subprocess.run(["systemd-run", "--user", "--collect", "--unit", unit, "--property=Type=exec",
                    "/bin/sleep", "180"], check=True, capture_output=True)
    try:
        direct = subprocess.check_output(query, text=True).strip()
        assert direct == "active" and inventory() == [direct]
    finally:
        subprocess.run(["systemctl", "--user", "stop", unit], check=True)
    assert "active" not in inventory()
    print("PASS Linux API matched a running systemd unit and observed its stop")

def verify(bins, systemd=False):
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
        root = Path(folder)
        registry = root/"subscriptions.sqlite"
        with contextlib.closing(sqlite3.connect(registry)) as db, db:
            db.executescript((Path(__file__).resolve().parents[2]/"registry/src/schema.sql").read_text())
        os.environ["GARLIC_SUBSCRIPTION_DB"] = str(registry)
        work = root/"exit"
        _, user, request = start_exit(work, bins, stack)
        principal = request("/v1/auth/me", token=user)["principal"]
        group = str(uuid.uuid4())
        with contextlib.closing(sqlite3.connect(registry)) as db, db:
            db.execute("INSERT INTO subscriptions VALUES(?, 'fixture', 5)", (group,))
            db.execute("INSERT INTO account_aliases VALUES(?, ?, 'legacy')", (principal["user_id"], group))
        password = secrets.token_urlsafe(24)
        account = str(work/"users.json")
        for args in (["add",account,"owner","--password-stdin"], ["role",account,"owner","admin"]):
            subprocess.run([executable(bins,"garlic-auth"),"users",*args],check=True,input=password,
                           text=True,capture_output=True)
        admin = request("/v1/auth/login", {"username":"owner","password":password})["token"]
        owner_id = request("/v1/auth/me", token=admin)["principal"]["user_id"]
        with contextlib.closing(sqlite3.connect(registry)) as db, db:
            db.execute("INSERT INTO account_aliases VALUES(?, ?, 'owner')", (owner_id, group))
        assert request("/v1/subscription/me", token=user)["manage_servers"] is False
        assert request("/v1/subscription/me", token=admin)["manage_servers"] is True
        print("PASS server management visibility follows account role for two aliases on the same subscription")
        for path in ("/v1/infra/access", "/v1/infra/services"):
            for token, status in ((None, 401), (user, 403)):
                try:
                    request(path, token=token)
                except HTTPError as error:
                    assert error.code == status, error.code
                else:
                    raise AssertionError("unauthorized server management read succeeded")
        assert request("/v1/infra/access", token=admin)["manage_servers"] is True
        inventory = request("/v1/infra/services", token=admin)
        services = inventory["services"]
        assert any(row["name"] == "coordinator" and row["state"] == "active" for row in services)
        print("PASS server management access and service inventory: anonymous 401, user 403, admin 200")
        users = "/v1/auth/users"
        create = {"action": "create", "username": "new subscriber"}
        for token, status in ((None, 401), (user, 403)):
            for body in (None, create, {"action": "remove", "username": "owner"}):
                try:
                    request(users, body, token)
                except HTTPError as error:
                    assert error.code == status, error.code
                else:
                    raise AssertionError("unauthorized user management succeeded")
        created = request(users, create, admin)
        subscriber = created["token"]
        assert created["user"]["device_limit"] == 5
        assert request("/v1/subscription/me", token=subscriber)["device_limit"] == 5
        assert any(row["username"] == create["username"] and row["device_limit"] == 5 for row in request(users, token=admin))
        request(users, {"action": "remove", "username": create["username"]}, admin)
        try:
            request("/v1/auth/me", token=subscriber)
        except HTTPError as error:
            assert error.code == 401, error.code
        else:
            raise AssertionError("deleted account key still works")
        diagnostics = request("/v1/infra/services", token=admin)["diagnostics"]
        account = next(stage for stage in diagnostics["stages"] if stage["stage"] == "account_admin")
        assert account["client_errors"] >= 6 and account["server_errors"] == 0
        print("PASS admin creates a five-device subscription, removes it, and sees aggregated authorization failures")
        if systemd:
            check_systemd(request, admin)
        change = "/v1/infra/maintenance"
        for enabled, expected in ((True, ["t2"]), (False, [])):
            body = {"node":"w3.cs2u.ru","enabled":enabled}
            before = request("/v1/subscription/me", token=user)["maintenance_nodes"]
            for token, status in ((None,401),(user,403)):
                try:
                    request(change, body, token)
                except HTTPError as error:
                    assert error.code == status, error.code
                else:
                    raise AssertionError("unauthorized maintenance write succeeded")
                assert request("/v1/subscription/me", token=user)["maintenance_nodes"] == before
            assert request(change, body, admin)["maintenance_nodes"] == expected
            assert request("/v1/subscription/me", token=user)["maintenance_nodes"] == expected
        print("PASS anonymous 401, client 403 for on/off, admin writes, subscriber observes both transitions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bins", type=Path)
    parser.add_argument("--systemd", action="store_true")
    args = parser.parse_args()
    verify(args.bins.resolve(), args.systemd)
