"""Functional acceptance checks for local Garlic operator fixtures.

Only preconfigured numeric IPv4 loopback endpoints are reachable. Coordinator
checks read existing subscription APIs. The entry probe uses the existing
Garlic client with one ingress origin and a required relay exit; it cannot
fall back to direct routes or installed connectors. No real inventory, SSH,
admin endpoint, live account mutation, or OS network change is performed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from fleet_rollout import ROLES, SHA256
from remote_fleet_protocol import CHECK


DOMAIN = b"Garlic subscription view v1\0"
MAX_BODY = 1024 * 1024
TOKEN = re.compile(r"[A-Za-z0-9._~-]{1,128}")
EXIT_ID = re.compile(r"[A-Za-z0-9_-]{43}")
_ERRORS = (OSError, ValueError, RuntimeError, http.client.HTTPException,
           subprocess.SubprocessError, KeyError, TypeError, OverflowError)


def _origin(origin):
    url = urlsplit(origin)
    if ((url.scheme, url.hostname, url.username, url.password) != ("https", "127.0.0.1", None, None)
        or url.path not in ("", "/") or url.query or url.fragment or not url.port):
        raise ValueError("proof requires an explicit numeric IPv4 loopback HTTPS port")
    return f"https://127.0.0.1:{url.port}", url.port


def _left(end):
    remaining = end - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("functional proof exceeded its deadline")
    return min(remaining, 3.0)


def _decode(data):
    if len(data) > MAX_BODY:
        raise ValueError("oversized workload response")
    return json.loads(data)


@dataclass(frozen=True)
class DeviceSigner:
    public: bytes
    sign: Callable[[bytes], bytes]

    def proof(self, expiry):
        if type(self.public) is not bytes or len(self.public) != 32:
            raise ValueError("expected a provisioned Ed25519 verification key")
        message = self.public + secrets.token_bytes(32) + expiry.to_bytes(8, "big")
        signature = self.sign(DOMAIN + message)
        if type(signature) is not bytes or len(signature) != 64:
            raise ValueError("invalid local signer result")
        encoded = base64.urlsafe_b64encode(message + signature).decode("ascii").rstrip("=")
        return {"proof": "garlic:view:v1:" + encoded}


def _subscription(body, expected, active, revoked):
    if not isinstance(body, dict) or body["id"] != expected:
        return None
    devices = body["devices"]
    count = body["active_devices"]
    if not isinstance(devices, list) or type(count) is not int or count != len(devices) or not devices:
        return None
    ids = [d["id"] for d in devices]
    if active not in ids or revoked in ids or not all(isinstance(d, str) for d in ids):
        return None
    if len(set(ids)) != len(ids):
        return None
    return sorted(ids), body["device_limit"]


@dataclass(frozen=True)
class CoordinatorCheck:
    origin: str
    ca: Path
    alias: str
    subscription_id: str
    active: DeviceSigner
    revoked: DeviceSigner

    def _request(self, port, ctx, method, path, end, *, token=None, body=None):
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=_left(end))
        try:
            headers = {"Accept": "application/json", "Connection": "close"}
            if token:
                headers["Authorization"] = "Bearer " + token
            if body is not None:
                headers["Content-Type"] = "application/json"
                body = json.dumps(body).encode("ascii")
            conn.request(method, path, body=body, headers=headers)
            reply = conn.getresponse()
            _left(end)
            if reply.status != 200:
                return reply.status, None
            data = reply.read(MAX_BODY + 1)
            _left(end)
            return reply.status, _decode(data)
        finally:
            conn.close()

    def __call__(self):
        try:
            _, port = _origin(self.origin)
            if not TOKEN.fullmatch(self.alias) or not self.subscription_id or self.active.public == self.revoked.public:
                return False
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=str(self.ca))
            end = time.monotonic() + 11
            expiry = int(time.time()) + 45
            status, alias = self._request(port, ctx, "GET", "/v1/subscription/me", end, token=self.alias)
            if status != 200:
                return False
            expected = _subscription(alias, self.subscription_id, self.active.public.hex(), self.revoked.public.hex())
            if expected is None:
                return False
            status, paired = self._request(port, ctx, "POST", "/v1/subscription/device/view", end,
                                           body=self.active.proof(expiry))
            if status != 200 or _subscription(
                paired, self.subscription_id, self.active.public.hex(), self.revoked.public.hex()
            ) != expected:
                return False
            # 401 is a revocation decision. Connection errors and 5xx are not.
            invalid, _ = self._request(port, ctx, "POST", "/v1/subscription/device/view", end,
                                       body=self.revoked.proof(expiry))
            return invalid == 401
        except _ERRORS:
            return False


def _recv(s, length, deadline):
    remaining = bytearray()
    while len(remaining) < length:
        s.settimeout(_left(deadline))
        data = s.recv(length - len(remaining))
        if not data:
            raise OSError("early close on workload proof")
        remaining.extend(data)
    return bytes(remaining)


def _proxy_ready(address, process, end):
    while process.poll() is None:
        try:
            return socket.create_connection(address, timeout=min(_left(end), .2))
        except ConnectionRefusedError:
            time.sleep(min(_left(end), .05))
    raise OSError("local canary client exited")


def _route_status(port, end, origin, size):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=_left(end))
    try:
        conn.request("GET", "/status", headers={"Connection":"close"})
        response = conn.getresponse()
        if response.status != 200:
            return False
        found = _decode(response.read(MAX_BODY+1))
        route = found["last_route"]
        transport = found["transport"]
        return (route["origin"] == origin and route["via"] == "through_ru" and
                transport["segment"] == "client_to_entry" and transport["confirmed"] is True and
                type(found["tx_bytes"]) is int and found["tx_bytes"] >= size and
                type(found["rx_bytes"]) is int and found["rx_bytes"] >= size)
    finally:
        conn.close()


@dataclass(frozen=True)
class EntryCheck:
    origin: str
    ca: Path
    alias: str
    required_exit: str
    echo_port: int
    client: Path
    client_sha256: str

    def __call__(self):
        try:
            origin, ingress_port = _origin(self.origin)
            if (not TOKEN.fullmatch(self.alias) or not EXIT_ID.fullmatch(self.required_exit)
                or not SHA256.fullmatch(self.client_sha256)
                or type(self.echo_port) is not int or not 1 <= self.echo_port <= 65535
                or self.echo_port == ingress_port):
                return False
            exit_bytes = base64.urlsafe_b64decode(self.required_exit + "=")
            if len(exit_bytes) != 32 or base64.urlsafe_b64encode(exit_bytes).decode().rstrip("=") != self.required_exit:
                return False
            return self._verified_round_trip(origin)
        except _ERRORS:
            return False

    def _verified_round_trip(self, origin):
        with tempfile.TemporaryDirectory(prefix="garlic-entry-workload-") as temp:
            root = Path(temp)
            core = root/"garlic-internal-network"
            with self.client.open("rb") as source, core.open("xb") as staged:
                budget = 256 * 1024 * 1024
                for data in iter(lambda: source.read(1024 * 1024), b""):
                    budget -= len(data)
                    if budget < 0:
                        return False
                    staged.write(data)
            digest = hashlib.sha256()
            with core.open("rb") as candidate:
                for data in iter(lambda: candidate.read(1024 * 1024), b""):
                    digest.update(data)
            if not hmac.compare_digest(digest.hexdigest(), self.client_sha256):
                return False
            core.chmod(0o500)
            env = {k:v for k,v in os.environ.items()
                   if not k.startswith("GARLIC_") and not k.lower().endswith("_proxy")}
            env.update(HOME=temp,XDG_CONFIG_HOME=temp,XDG_DATA_HOME=temp,
                       GARLIC_CA_CERT=str(self.ca.resolve(strict=True)),GARLIC_CLIENT_CONFIG=str(root/"client.json"),
                       GARLIC_ROUTE_MODE="ru",GARLIC_CONTROL_URLS=origin,GARLIC_STORAGE_URLS="",
                       GARLIC_REQUIRED_RELAY_EXIT=self.required_exit)
            end = time.monotonic() + 12
            subprocess.run([str(core),"set-key","--key-stdin",origin], check=True,
                           input=(self.alias+"\n").encode("ascii"), timeout=_left(end),
                           cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            with socket.socket() as bound:
                bound.bind(("127.0.0.1",0))
                address = bound.getsockname()
            args = [str(core),"proxy","--bind",f"127.0.0.1:{address[1]}"]
            with subprocess.Popen(args,cwd=root,env=env,stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as process:
                try:
                    with _proxy_ready(address,process,end) as conn:
                        peer = f"127.0.0.1:{self.echo_port}"
                        conn.sendall(f"CONNECT {peer} HTTP/1.1\r\nHost: {peer}\r\n\r\n".encode("ascii"))
                        header = bytearray()
                        while not header.endswith(b"\r\n\r\n"):
                            if len(header) >= 8192:
                                return False
                            header.extend(_recv(conn,1,end))
                        if not header.startswith(b"HTTP/1.1 200 "):
                            return False
                        nonce = secrets.token_bytes(64)
                        conn.sendall(nonce)
                        if not hmac.compare_digest(_recv(conn,len(nonce),end),nonce):
                            return False
                    return _route_status(address[1],end,origin,len(nonce))
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=2)


@dataclass(frozen=True)
class ProvisionedChecks:
    role: str
    candidate: Callable[[], bool] | None
    restored: Callable[[], bool] | None


class RoleProofs:
    """Fixed role/phase dispatch for LocalGuardAdapter (no implicit fallback)."""

    def __init__(self, nodes: dict[str, ProvisionedChecks]):
        self.nodes = dict(nodes)

    def check(self, node, phase):
        configured = self.nodes.get(node.id)
        if configured is None or configured.role != node.role or node.role not in ROLES or phase not in ("candidate","restored"):
            return None
        probe = getattr(configured, phase)
        if probe is None:
            return None
        try:
            return CHECK[node.role] if probe() is True else None
        except _ERRORS:
            return None

    def __call__(self, node, phase):
        return self.check(node,phase) is not None
