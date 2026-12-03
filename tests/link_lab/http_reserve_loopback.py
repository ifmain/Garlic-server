"""Synthetic exact daemon HTTPS reserve test; all destinations are loopback.

Usage: python3 tests/link_lab/http_reserve_loopback.py GARLIC_SERVER GARLIC_AUTH [CLIENT_TEST_BIN]
Requires the local cryptography package. Never pass a live service config.
"""
import base64
import contextlib
import datetime
import hashlib
import http.client
import json
import os
import pathlib
import secrets
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

AUDIENCE = "loopback-test/http"
DOMAIN = b"Garlic personal HTTPS reserve v1\0"
SERVER = pathlib.Path(sys.argv[1]).resolve()
AUTH = pathlib.Path(sys.argv[2]).resolve()
CLIENT_TEST = pathlib.Path(sys.argv[3]).resolve() if len(sys.argv) == 4 else None
ROOT = pathlib.Path(__file__).resolve().parents[2]
SSH_CLI = os.environ.get("GARLIC_TEST_SSH_ENROLLMENT_CLI")
SSH_PROFILE = {
    "exit": "fixture-east", "address": "ssh://fixture.invalid:2222",
    "user": "garlic-ssh-managed-fixture",
    "host_fingerprint": "SHA256:" + base64.b64encode(bytes([77]) * 32).rstrip(b"=").decode(),
}


def certificates(work):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca, leaf = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Garlic loopback fixture CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Garlic loopback fixture")])

    def builder(subject, public):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                .serial_number(x509.random_serial_number()).public_key(public)
                .not_valid_before(now - datetime.timedelta(minutes=1))
                .not_valid_after(now + datetime.timedelta(hours=1)))

    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca.public_key())
    ca_aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski)
    ca_cert = (builder(ca_name, ca.public_key())
               .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
               .add_extension(ca_ski, critical=False)
               .add_extension(ca_aki, critical=False)
               .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), critical=True)
               .sign(ca, hashes.SHA256()))
    import ipaddress
    server_cert = (builder(leaf_name, leaf.public_key())
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(ca_aki, critical=False)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf.public_key()), critical=False)
                   .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None), critical=True)
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.IPAddress(ipaddress.ip_address("192.0.2.5"))]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                   .sign(ca, hashes.SHA256()))
    enc = serialization.Encoding.PEM
    (work / "ca.pem").write_bytes(ca_cert.public_bytes(enc))
    (work / "cert.pem").write_bytes(server_cert.public_bytes(enc))
    (work / "ca.der").write_bytes(ca_cert.public_bytes(serialization.Encoding.DER))
    (work / "leaf.der").write_bytes(server_cert.public_bytes(serialization.Encoding.DER))
    (work / "key.pem").write_bytes(leaf.private_bytes(
        enc, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.create_default_context(cafile=str(work / "ca.pem"))
    context.set_alpn_protocols(["http/1.1"])
    return context


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def device_proof(key, audience=AUDIENCE):
    public = key.public_key().public_bytes_raw()
    nonce = secrets.token_bytes(32)
    expires = int(time.time()) + 35
    signed = DOMAIN + public + nonce + expires.to_bytes(8, "big", signed=True) + audience.encode()
    return dict(installation_key=b64(public), nonce=b64(nonce), expires_at=expires,
                signature=b64(key.sign(signed)))


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while chunk := self.request.recv(65536):
            self.request.sendall(chunk)


class LocalServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


def ssh_enrollment_fixture(api, db_path, tokens, env, work):
    issue_path = "/v1/reserve/ssh/issue"
    redeem_path = "/v1/reserve/ssh/redeem"
    installation, ssh_key = (ed25519.Ed25519PrivateKey.generate() for _ in range(2))
    public = installation.public_key().public_bytes_raw()
    peer = ssh_key.public_key().public_bytes_raw()
    with contextlib.closing(sqlite3.connect(db_path)) as db:
        db.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at)"
                   "VALUES(?,'fixture_owner','synthetic SSH device',0)", (public,))
        db.commit()
    owner, other = tokens["fixture_owner"], tokens["fixture_other"]
    request = {"installation_key": b64(public)}
    exit_name = SSH_PROFILE["exit"]

    def registry(op, *args):
        return subprocess.run([SSH_CLI, op, db_path, *args], cwd=work, env=env, timeout=8,
                              check=True, capture_output=True, text=True).stdout

    def keys():
        name = SSH_PROFILE["user"]
        return registry("authorized-keys", exit_name, name, name)

    assert api(issue_path, request)[0] == 401
    assert api(issue_path, request, owner)[0] == 401  # no operator scope yet
    registry("set-targets", public.hex(), exit_name, "192.0.2.9:443")
    assert not keys(), "policy alone must not install a public key"
    assert api(issue_path, request, other)[0] == 401
    assert api(issue_path, dict(request, exit="choose-my-own"), owner)[0] == 422
    code, cache, challenge = api(issue_path, request, owner)
    assert code == 200 and cache == "no-store"
    assert set(challenge) == {"exit", "nonce", "expires_in"} and challenge["exit"] == exit_name
    assert challenge["expires_in"] == 120

    def proof(challenge, requested_exit):
        nonce = base64.urlsafe_b64decode(challenge["nonce"] + "=")
        signed = (b"garlic:managed-ssh-enrollment:v1\0" + public + peer + nonce + requested_exit.encode())
        return dict(request, ssh_public_key=b64(peer), nonce=challenge["nonce"],
                    installation_signature=b64(installation.sign(signed)), ssh_signature=b64(ssh_key.sign(signed)))

    good = proof(challenge, exit_name)
    bad = dict(good, ssh_signature=good["installation_signature"])
    assert api(redeem_path, good)[0] == 401
    assert api(redeem_path, good, other)[0] == 401
    assert api(redeem_path, proof(challenge, "fixture-wrong-exit"), owner)[0] == 401
    assert api(redeem_path, bad, owner)[0] == 401
    assert not keys(), "bad ownership, exit or SSH proof must not bind"
    code, cache, metadata = api(redeem_path, good, owner)
    assert code == 200 and cache == "no-store"
    wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + peer
    pin = "SHA256:" + base64.b64encode(hashlib.sha256(wire).digest()).rstrip(b"=").decode()
    assert metadata == dict(SSH_PROFILE, identity_fingerprint=pin)
    assert 'permitopen="192.0.2.9:443"' in keys()
    assert api(redeem_path, good, owner)[0] == 401
    new = api(issue_path, request, owner)[2]
    with contextlib.closing(sqlite3.connect(db_path)) as db:
        db.execute("UPDATE devices SET revoked_at=unixepoch() WHERE installation_key=?", (public,))
        db.commit()
    assert api(redeem_path, proof(new, exit_name), owner)[0] == 401
    assert api(issue_path, request, owner)[0] == 401
    assert not keys()
    print("PASS SSH enrollment through native TLS: exact owner/existing scope + dual proof; metadata only, replay and revoked rejected")


def run(work):
    ctx = certificates(work)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    origin = f"https://127.0.0.1:{port}"
    env = {k: v for k, v in os.environ.items() if not k.startswith("GARLIC_")}
    env.update(GARLIC_STORAGE_BIND=f"127.0.0.1:{port}", GARLIC_PUBLIC_URL=origin,
               GARLIC_AUTH_FILE=str(work / "users.json"), GARLIC_SUBSCRIPTION_DB=str(work / "registry.db"),
               GARLIC_CA_CERT=str(work / "ca.pem"), GARLIC_TLS_CERT=str(work / "cert.pem"), GARLIC_TLS_KEY=str(work / "key.pem"),
               GARLIC_STORAGE_STATE_FILE=str(work / "state.json"), GARLIC_INFRA_KEYS_FILE=str(work / "keys.json"),
               GARLIC_NODE_IDENTITY_FILE=str(work / "identity.json"), GARLIC_NODE_LABEL="http-reserve-loopback",
               GARLIC_DIRECT_ONLY="1", GARLIC_DEV_MODE="1", GARLIC_DEV_ALLOW_PRIVATE_PROXY_TARGETS="1",
               GARLIC_REQUIRE_DEVICE_LEASE="1",
               GARLIC_HTTP_RESERVE_AUDIENCE=AUDIENCE)
    if SSH_CLI:
        profile = work / "synthetic-ssh-profile.json"
        profile.write_text(json.dumps(SSH_PROFILE))
        env["GARLIC_SSH_RESERVE_PROFILE"] = str(profile)

    def cli(*args, secret=None):
        subprocess.run([AUTH, *args], cwd=work, env=env, input=secret, text=True,
                       stdout=subprocess.DEVNULL, check=True, timeout=25)

    cli("keys", "init", work / "keys.json", "http-reserve-loopback")
    cli("identity", "challenge", work / "identity.json", work / "keys.json", "http-reserve-loopback")
    cli("users", "init", work / "users.json")
    passwords = {owner: secrets.token_urlsafe(24) for owner in ("fixture_owner", "fixture_other")}
    for owner, password in passwords.items():
        cli("users", "add", work / "users.json", owner, "--password-stdin", secret=password)

    def api(path, payload=None, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=3)
        try:
            conn.request("GET" if payload is None else "POST", path,
                         body=None if payload is None else json.dumps(payload), headers=headers)
            response = conn.getresponse()
            raw = response.read()
            payload = (json.loads(raw) if (response.getheader("Content-Type") or "").startswith("application/json")
                       else raw.decode("utf-8", errors="replace"))
            return response.status, response.getheader("Cache-Control"), payload
        finally:
            conn.close()

    def connect(target, username=None, password=None):
        stream = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=3),
                                 server_hostname="127.0.0.1")
        stream.settimeout(3)
        try:
            head = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
            if username is not None:
                field = base64.b64encode(f"{username}:{password}".encode()).decode()
                head += f"Proxy-Authorization: Basic {field}\r\n"
            stream.sendall((head + "\r\n").encode())
            response = bytearray()
            while not response.endswith(b"\r\n\r\n") and len(response) < 4096:
                chunk = stream.recv(1)
                assert chunk, "unexpected EOF before CONNECT status"
                response += chunk
            return int(response.split(b" ", 2)[1]), stream
        except BaseException:
            stream.close()
            raise

    with contextlib.ExitStack() as stack:
        log = stack.enter_context((work / "fixture.log").open("w"))
        process = subprocess.Popen([SERVER, "--role", "exit"], env=env, cwd=work, stdout=log, stderr=log)
        def stop():
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
        stack.callback(stop)
        for _ in range(100):
            try:
                if api("/health")[0] == 200:
                    break
            except OSError:
                if process.poll() is not None:
                    raise RuntimeError("fixture exited before readiness") from None
                time.sleep(.04)
        else:
            raise RuntimeError("fixture was not ready")
        users, tokens = {}, {}
        for owner, password in passwords.items():
            status, _, login = api("/v1/auth/login", {"username": owner, "password": password})
            assert status == 200
            tokens[owner] = login["token"]
            status, _, me = api("/v1/auth/me", token=tokens[owner])
            assert status == 200
            users[owner] = me["user"]["user_id"]
        key = (ed25519.Ed25519PrivateKey.from_private_bytes(bytes([31]) * 32)
               if CLIENT_TEST else ed25519.Ed25519PrivateKey.generate())
        public = key.public_key().public_bytes_raw()
        second_key = ed25519.Ed25519PrivateKey.generate()
        second_public = second_key.public_key().public_bytes_raw()
        with contextlib.closing(sqlite3.connect(work / "registry.db")) as db:
            db.executescript((ROOT / "registry/src/schema.sql").read_text())
            db.executescript((ROOT / "registry/src/http_reserve.sql").read_text())
            db.executemany("INSERT INTO subscriptions VALUES (?, 'fixture', 5)", [(n,) for n in users])
            db.executemany("INSERT INTO account_aliases VALUES (?, ?, 'fixture')",
                           [(uid, n) for n, uid in users.items()])
            db.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at)"
                       "VALUES (?,'fixture_owner','fixture',0)", (public,))
            db.commit()
            assert api("/v1/reserve/http/issue", device_proof(key))[0] == 401
            db.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at)"
                       "VALUES (?,'fixture_owner','second device',0)", (second_public,))
            db.executemany("INSERT INTO http_reserve_access VALUES (?,?)",
                           [(device, AUDIENCE) for device in (public, second_public)])
            db.commit()

        if SSH_CLI:
            ssh_enrollment_fixture(api, work / "registry.db", tokens, env, work)
        else:
            no_ssh = {"installation_key": b64(public)}
            assert api("/v1/reserve/ssh/issue", no_ssh, tokens["fixture_owner"])[0] == 404

        echo = stack.enter_context(LocalServer(("127.0.0.1", 0), Echo))
        th = threading.Thread(target=echo.serve_forever, daemon=True)
        th.start()
        stack.callback(echo.shutdown)
        target = f"127.0.0.1:{echo.server_address[1]}"
        if os.environ.get("GARLIC_TEST_WINDOWS_DEV_CORE"):
            from windows_dev_reserve import verify
            verify(work, port, tokens["fixture_owner"], AUDIENCE, echo.server_address[1], key)
        if os.environ.get("GARLIC_TEST_ANDROID_ADB"):
            from android_dev_reserve import verify
            verify(work, port, tokens["fixture_owner"], AUDIENCE, echo.server_address[1], api)
        if CLIENT_TEST:
            session = tokens["fixture_owner"]
            status, _, claim = api("/v1/auth/device/claim", {"device_id": str(uuid.uuid4())}, session)
            assert status == 200 and claim["token"]
            client_env = dict(env, GARLIC_TEST_HTTPS_RESERVE_ORIGIN=origin,
                              GARLIC_TEST_HTTPS_RESERVE_ORDINARY_SESSION=session,
                              GARLIC_TEST_HTTPS_RESERVE_ORDINARY_LEASE=claim["token"],
                              GARLIC_TEST_HTTPS_RESERVE_ECHO=target,
                              GARLIC_TEST_HTTPS_RESERVE_CA=str(work / "ca.der"),
                              GARLIC_TEST_HTTPS_RESERVE_LEAF=str(work / "leaf.der"))
            if os.environ.get("GARLIC_TEST_ANDROID_IMPORT") == "1":
                client_env["GARLIC_TEST_ANDROID_IMPORT"] = "1"
            subprocess.run([CLIENT_TEST, "managed_https_native_loopback", "--ignored"],
                           cwd=work, env=client_env, check=True, timeout=25)

        assert api("/v1/reserve/http/issue", device_proof(key, "other/http"))[0] == 401
        proof = device_proof(key)
        status, cache, grant = api("/v1/reserve/http/issue", proof)
        assert status == 200 and cache == "no-store" and grant["audience"] == AUDIENCE
        assert grant["expires_at"] > int(time.time())
        assert api("/v1/reserve/http/issue", proof)[0] == 401

        status, stream = connect(target)
        stream.close()
        assert status == 407
        status, stream = connect(target, grant["username"], "invalid")
        stream.close()
        assert status == 407
        # A non-loopback destination is denied before DNS/connect even with a grant.
        status, stream = connect("192.0.2.1:443", grant["username"], grant["password"])
        stream.close()
        assert status == 403

        status, _, sibling = api("/v1/reserve/http/issue", device_proof(second_key))
        assert status == 200 and sibling["password"] != grant["password"]
        status, sibling_stream = connect(target, sibling["username"], sibling["password"])
        stack.enter_context(sibling_stream)
        assert status == 200
        sibling_stream.sendall(b"a")
        assert sibling_stream.recv(1) == b"a"

        status, stream = connect(target, grant["username"], grant["password"])
        with stream:
            assert status == 200
            sent = secrets.token_bytes(128)
            stream.sendall(sent)
            received = bytearray()
            while len(received) < len(sent):
                next_bytes = stream.recv(len(sent) - len(received))
                assert next_bytes, "unexpected EOF during echo"
                received += next_bytes
            assert received == sent
            request = {"device_id": public.hex()}
            assert api("/v1/reserve/http/revoke", request)[0] == 401
            assert api("/v1/reserve/http/revoke", request, tokens["fixture_other"])[0] == 404
            stream.sendall(b"x")
            assert stream.recv(1) == b"x"
            assert api("/v1/reserve/http/revoke", request, tokens["fixture_owner"])[0] == 200
            stream.settimeout(5)
            try:
                assert not stream.recv(1), "proxy still delivering traffic after revoke"
            except ssl.SSLEOFError:
                pass
        status, stream = connect(target, grant["username"], grant["password"])
        stream.close()
        assert status == 407
        assert api("/v1/reserve/http/issue", device_proof(key))[0] == 401
        sibling_stream.sendall(b"b")
        assert sibling_stream.recv(1) == b"b", "sibling lost its established tunnel"
        status, reopened = connect(target, sibling["username"], sibling["password"])
        with reopened:
            assert status == 200, "sibling could not open another tunnel"
            reopened.sendall(b"c")
            assert reopened.recv(1) == b"c"
        print("PASS: revoking one device preserved the sibling's active connection and fresh CONNECT.")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="garlic-http-reserve-") as tmp:
        run(pathlib.Path(tmp))
    print("PASS: exact Garlic HTTPS daemon issued an eligible signed-device grant, rejected bad proof/replay and invalid credentials, relayed loopback CONNECT bytes, prevented non-loopback CONNECT, denied foreign revoke and closed the active tunnel on owner revoke.")
