"""Synthetic managed SSH scope; run in a loopback-only namespace.

Usage: python3 tests/link_lab/managed_ssh_scope.py REGISTRY_SSH CLIENT_TEST_BIN.
Requires offline cryptography and the repo's local rust SSH test server.
It exercises channels from registry output, not an installed OpenSSH daemon.
"""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric import ed25519


SCHEMA = Path(__file__).resolve().parents[2] / "registry/src/schema.sql"
REGISTRY = Path(sys.argv[1]).resolve()
CLIENT = Path(sys.argv[2]).resolve()
ACCOUNT = "garlic-ssh-managed-lab"


def run(tmp):
    db = tmp / "registry.db"
    with sqlite3.connect(db) as conn:
        conn.executescript(SCHEMA.read_text())
        conn.execute("INSERT INTO subscriptions VALUES ('fixture','fixture',5)")
        for n in (21, 22):
            conn.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at)"
                         " VALUES (?,'fixture','fixture',0)", (bytes([n]) * 32,))

    env = {k: v for k, v in os.environ.items() if not k.startswith("GARLIC_")}

    def registry(op, *args, ok=True):
        done = subprocess.run([REGISTRY, op, db, *args], text=True, capture_output=True,
                              env=env, cwd=tmp, timeout=4)
        assert (done.returncode == 0) == ok, (op, done.stderr)
        if not ok:
            assert not done.stdout
        return done.stdout

    def key(n):
        return ed25519.Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32).public_key().public_bytes_raw().hex()

    def output(exit):
        return registry("authorized-keys", exit, ACCOUNT, ACCOUNT)

    a, b = (bytes([n]).hex() * 32 for n in (21, 22))
    assert not output("east")
    registry("authorized-keys", "east", ACCOUNT, "manual-fixture", ok=False)
    registry("authorized-keys", "east", ok=False)  # old unscoped invocation no longer emits
    registry("assign", a, key(51), "east", ok=False)
    registry("set-targets", a, "east", "192.0.2.4:443")
    registry("set-targets", b, "east", "192.0.2.4:8443")
    registry("set-targets", a, "west", "192.0.2.4:9443")
    for device, seed, exit in ((a, 51, "east"), (b, 52, "east"), (a, 51, "west")):
        registry("assign", device, key(seed), exit)
    before = output("east")
    west = output("west")
    registry("revoke", a, "east")
    after = output("east")
    assert output("west") == west
    registry("issue-enrollment", a, "east", ok=False)
    fixture = tmp / "generated-keys.json"
    fixture.write_text(json.dumps([before, after, west]))
    env["GARLIC_TEST_SSH_SCOPE_FIXTURE"] = str(fixture)
    test = "proxy::connector::managed_ssh_tests::managed_ssh_registry_policy_loopback"
    result = subprocess.run([CLIENT, "--exact", test, "--ignored", "--format", "pretty"],
                            env=env, cwd=tmp, timeout=15, check=True, stdout=subprocess.PIPE, text=True)
    if f"test {test} ... ok" not in result.stdout.splitlines():
        raise AssertionError("The client binary did not execute the managed SSH policy test")
    print(result.stdout, end="")



if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="garlic-managed-policy-") as private:
        run(Path(private))
    print("PASS exact registry outputs: allowed synthetic SSH echo, denied adjacent ports/hosts/alias, scoped new-login revoke, sibling grant intact")
