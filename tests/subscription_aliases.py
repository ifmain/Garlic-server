"""Loopback TLS check using the actual coordinator and its legacy key issuer."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request

from windows_module_reload import certificates, free_port, wait


def verify(folder, binaries, schema, gui=None, screenshots=None, android=None):
    certificates(folder)
    port = free_port()
    origin = f"https://127.0.0.1:{port}"
    accounts = folder / "users.json"
    database = folder / "registry.sqlite"
    env = dict(os.environ, GARLIC_STORAGE_BIND=f"127.0.0.1:{port}", GARLIC_PUBLIC_URL=origin,
               GARLIC_AUTH_FILE=str(accounts), GARLIC_SUBSCRIPTION_DB=str(database),
               GARLIC_STORAGE_STATE_FILE=str(folder / "state.json"), GARLIC_DIRECT_ONLY="1",
               GARLIC_CLIENT_CONFIG=str(folder/"client.json"), APPDATA=str(folder), LOCALAPPDATA=str(folder),
               GARLIC_CA_CERT=str(folder / "ca.pem"),
               GARLIC_TLS_CERT=str(folder / "cert.pem"), GARLIC_TLS_KEY=str(folder / "key.pem"),
               GARLIC_INFRA_KEYS_FILE=str(folder / "keys.json"), GARLIC_NODE_LABEL="fixture")
    for var in ["GARLIC_ACCOUNT_AUTHORITY", "GARLIC_NETWORK_UPSTREAM", "GARLIC_PROTOCOL_MODULES",
                "GARLIC_NETWORK_FILE", "GARLIC_NODE_IDENTITY_FILE"]:
        env.pop(var, None)

    env["GARLIC_NODE_IDENTITY_FILE"] = str(folder / "identity.json")

    def cli(*args, secret=None):
        subprocess.run([binaries / "garlic-auth.exe", *args], env=env, cwd=folder, check=True,
                       input=secret, text=True, stdout=subprocess.DEVNULL, timeout=30)

    password = secrets.token_urlsafe(24)
    cli("keys", "init", env["GARLIC_INFRA_KEYS_FILE"], "test")
    cli("identity", "challenge", env["GARLIC_NODE_IDENTITY_FILE"], env["GARLIC_INFRA_KEYS_FILE"], "fixture")
    cli("users", "init", accounts)
    cli("users", "add", accounts, "operator", "--password-stdin", secret=password)
    cli("users", "role", accounts, "operator", "admin")
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=folder/"ca.pem")))

    def request(path, body=None, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        data = json.dumps(body).encode() if body is not None else None
        with opener.open(Request(origin + path, data=data, headers=headers), timeout=5) as response:
            return json.load(response)

    with contextlib.ExitStack() as cleanup:
        server = subprocess.Popen([binaries/"garlic-server.exe", "--role", "exit"], cwd=folder, env=env)
        def stop():
            server.terminate()
            server.wait(timeout=10)
        cleanup.callback(stop)
        wait(lambda: request("/v1/auth/info"))
        admin = request("/v1/auth/login", {"username": "operator", "password": password})["token"]
        with contextlib.closing(sqlite3.connect(database)) as db, db:
            db.executescript(schema.read_text())
        keys = [request("/v1/auth/users", {"action": "create", "username": name}, admin)["token"]
                for name in ("first", "second", "other")]
        profiles = [request("/v1/auth/me", token=key)["user"] for key in keys]
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        installations = [Ed25519PrivateKey.generate() for _ in range(3)]
        device_keys = [key.public_key().public_bytes_raw() for key in installations]
        first_scope, other_scope = "1" * 32, "2" * 32
        with contextlib.closing(sqlite3.connect(database)) as db, db:
            db.executemany("INSERT INTO subscriptions VALUES (?,?,?)",
                           [(first_scope,"shared",5), (other_scope,"other",None)])
            for profile, group in zip(profiles, [first_scope, first_scope, other_scope]):
                db.execute("UPDATE account_aliases SET subscription_id=? WHERE legacy_user_id=?",
                           (group, profile["user_id"]))
            db.executemany("INSERT INTO devices VALUES(?,?,?,1,NULL,?)",
                           [(device_keys[0],first_scope,"phone",None), (device_keys[1],first_scope,"revoked",2),
                            (device_keys[2],other_scope,"desktop",None)])
        path = "/v1/subscription/me"
        a, second, b = [request(path, token=key) for key in keys]
        grants = {scope: {"scope":scope, "publisher":"aa"*32, "expires_at":4102444800,
                          "url":f"https://storage.example/{scope}?fixture=1"}
                  for scope in (first_scope, other_scope)}
        grantfile = folder / "snapshot-downloads.json"
        grantfile.write_text(json.dumps(grants))
        for key,scope in zip(keys,(first_scope,first_scope,other_scope)):
            assert request(path,token=key)["snapshot_download"] == grants[scope]
        import base64
        import time
        device_path = "/v1/subscription/device/view"
        def read_proof(key, offset=60, domain=b"Garlic subscription view v1\0"):
            body = key.public_key().public_bytes_raw() + secrets.token_bytes(32) + (int(time.time()) + offset).to_bytes(8, "big")
            signed = body + key.sign(domain + body)
            return {"proof": "garlic:view:v1:" + base64.urlsafe_b64encode(signed).decode().rstrip("=")}
        once = read_proof(installations[0])
        assert request(device_path, once) == dict(a, snapshot_download=grants[first_scope])
        assert request(device_path, read_proof(installations[2])) == dict(b, snapshot_download=grants[other_scope])
        for invalid in [once, read_proof(installations[1]), read_proof(Ed25519PrivateKey.generate()),
                        read_proof(installations[0], -1), read_proof(installations[0], 600),
                        read_proof(installations[0], domain=b"Garlic subscription pairing v1\0")]:
            try:
                request(device_path, invalid)
            except HTTPError as error:
                assert error.code == 401
            else:
                raise AssertionError("invalid device proof accepted")
        grants[first_scope]["expires_at"] = 1
        grantfile.write_text(json.dumps(grants))
        assert request(path,token=keys[0]) == a
        grantfile.unlink()
        assert a == second and a["device_limit"] == 5 and a["active_devices"] == 1
        assert [x["name"] for x in a["devices"]] == ["phone"]
        assert b["device_limit"] is None and [x["name"] for x in b["devices"]] == ["desktop"]
        core = binaries / "garlic-internal-network.exe"
        subprocess.run([core, "set-key", "--key-stdin", origin], input=keys[1], text=True,
                       env=env, cwd=folder, stdout=subprocess.DEVNULL, check=True, timeout=15)
        actual = subprocess.check_output([core, "subscription"], env=env, cwd=folder, timeout=15)
        assert json.loads(actual) == a
        if gui:
            output = screenshots or folder / "screens"
            output.mkdir(parents=True, exist_ok=True)
            subprocess.run([gui, "--verify-ui", output], env=dict(env,GARLIC_TEST_PAIRING_UI="1"), cwd=folder, check=True, timeout=90)
            for theme in ("light", "dark"):
                assert (output / f"{theme}-devices.png").read_bytes().startswith(b"\x89PNG")
            import cv2
            decoder = cv2.QRCodeDetectorAruco()
            codes = []
            for theme in ("light", "dark"):
                shot = cv2.imread(str(output / f"{theme}-devices.png"))
                value, _, _ = decoder.detectAndDecode(shot)
                assert value.startswith("garlic:pair:v1:"), f"{theme} QR unreadable"
                codes.append(value)
            assert codes[0] != codes[1]
            response = request("/v1/subscription/pair/approve", {"code":codes[0], "name":"QR screen"}, keys[1])
            assert response == {"approved":True}
            devices = request(path, token=keys[1])["devices"]
            paired = next(d for d in devices if d["id"] not in {old["id"] for old in a["devices"]})
            request("/v1/subscription/device/revoke", {"device_id":paired["id"]}, keys[1])

        request("/v1/auth/users", {"action":"disable","username":"first"},admin)
        for key in (keys[0], None):
            try:
                request(path, token=key)
            except HTTPError as error:
                assert error.code == 401
            else:
                raise AssertionError("Unauthorized request accepted")
        assert request(path,token=keys[1]) == a
        assert request("/v1/auth/me",token=keys[1])["user"] == profiles[1]
        revoke = "/v1/subscription/device/revoke"
        phone = a["devices"][0]["id"]
        for key, target, status in [(keys[0], phone, 401), (None, phone, 401),
                                    (keys[2], phone, 404), (keys[1], "00"*32, 404),
                                    (keys[1], "invalid", 400)]:
            try:
                request(revoke, {"device_id": target}, key)
            except HTTPError as error:
                assert error.code == status, error.code
            else:
                raise AssertionError("Unexpected device revocation")
        assert request(path, token=keys[1]) == a
        if android:
            def verify_removed():
                assert request(path, token=keys[1])["active_devices"] == 0
                assert request(path, token=keys[2]) == b
            android(folder/"ca.pem", origin, keys[1], verify_removed)
        reply = subprocess.check_output([core, "subscription", "revoke", phone],
                                        env=env, cwd=folder, timeout=15)
        assert json.loads(reply) == {"revoked": True}
        assert request(revoke, {"device_id": phone}, keys[1]) == {"revoked": True}
        remaining = request(path, token=keys[1])
        assert remaining["active_devices"] == 0 and remaining["devices"] == []
        assert request(path, token=keys[2]) == b


        verify_pairing(request, core, folder, env, keys, database)


def verify_pairing(request, core, folder, env, keys, database):
    import base64
    import time
    from concurrent.futures import ThreadPoolExecutor
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    path = "/v1/subscription/pair/approve"
    def code_for(installation):
        cfg = folder / installation / "client.json"
        raw = subprocess.check_output([core, "subscription", "pair-code"], timeout=15,
                                      env=dict(env, GARLIC_CLIENT_CONFIG=str(cfg)))
        assert json.loads(cfg.with_suffix(".installation-key.json").read_text()).startswith("dpapi:")
        return json.loads(raw)["code"]

    def approve(code, token, name="new phone"):
        try:
            return 200, request(path, {"code":code, "name":name}, token)
        except HTTPError as error:
            return error.code, json.loads(error.read())

    code = code_for("installation-A")
    prefix = "garlic:pair:v1:"
    frame = bytearray(base64.urlsafe_b64decode(code.removeprefix(prefix) + "=="))
    frame[0] ^= 128
    altered = prefix + base64.urlsafe_b64encode(frame).decode().rstrip("=")
    assert approve(altered, keys[1])[0] == 400
    assert approve(code, None)[0] == 401
    assert approve(code, keys[0])[0] == 401
    for offset in (-1, 600):
        key = Ed25519PrivateKey.generate()
        body = key.public_key().public_bytes_raw() + os.urandom(32) + (int(time.time())+offset).to_bytes(8, "big")
        encoded = base64.urlsafe_b64encode(body + key.sign(b"Garlic subscription pairing v1\0" + body)).decode().rstrip("=")
        assert approve(prefix + encoded, keys[1])[0] == 400

    result = subprocess.run([core, "subscription", "approve", "new phone", "--code-stdin"],
                            input=code, text=True, capture_output=True, env=env, timeout=15, check=True)
    assert json.loads(result.stdout) == {"approved": True}
    assert approve(code, keys[1])[0] == 409
    assert approve(code_for("installation-A"), keys[2])[0] == 409
    assert approve(code_for("installation-A"), keys[1])[0] == 200
    view = request("/v1/subscription/me", token=keys[1])
    assert len(view["devices"]) == 1 and view["devices"][0]["name"] == "Garlic Legacy"

    with contextlib.closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE subscriptions SET device_limit=2 WHERE id=?",("1"*32,))
    candidates = [code_for("installation-B"), code_for("installation-C")]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda code: approve(code, keys[1])[0], candidates))
    assert sorted(results) == [200, 409], results
    assert request("/v1/subscription/me", token=keys[1])["active_devices"] == 2
    request("/v1/subscription/device/revoke", {"device_id":view["devices"][0]["id"]}, keys[1])
    assert approve(code_for("installation-A"), keys[1])[0] == 409
    assert approve(candidates[results.index(409)], keys[1])[0] == 200
    assert request("/v1/subscription/me", token=keys[2])["active_devices"] == 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("schema", type=Path)
    parser.add_argument("--gui", type=Path, help="packaged Windows GUI alongside its manager and core")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        verify(Path(folder), args.binaries.resolve(), args.schema.resolve(),
               args.gui.resolve() if args.gui else None,
               args.screenshots.resolve() if args.screenshots else None)
    print("PASS: shared subscription, isolated devices, legacy profile, revocation")
