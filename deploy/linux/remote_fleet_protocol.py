"""Pure protocol for a future dedicated Garlic rollout SSH subsystem.

This does not open SSH, run commands, authenticate an operator, install the
remote helper, or deploy. Supply an existing, explicitly authorized transport
that pins the actual server key before client authentication and opens only
the fixed garlic-rollout-v1 subsystem. Only arm and observe are modeled.
Host key pinning uses a curated, exact-name OpenSSH known_hosts file; unsupported
wildcards, hashed hosts and CA trust entries are never considered a pin.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import io
import ipaddress
import os
import re
import secrets
import stat
from dataclasses import dataclass, replace
from pathlib import Path
from typing import BinaryIO, ContextManager, Protocol

from fleet_rollout import ACTIVE, IDENT, ROLES, SHA256, STATES, TRIAL_ID, Node, Observation, Plan, RolloutError
from fleet_rollout import _canonical, _object, _read_json, reconcile_unknown, retire_reverted, run


SUBSYSTEM = "garlic-rollout-v1"
MAX_CONTROL = 64 * 1024
MAX_PIN_FILE = 2 * 1024 * 1024
MAX_ARTIFACT = 256 * 1024 * 1024
SUPPORTED_KEYS = {"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                  "ecdsa-sha2-nistp521", "ssh-rsa"}
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
LOGIN = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
PIN = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
NONCE = re.compile(r"[a-f0-9]{64}")
BOOT = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
PROCESS = re.compile(r"[1-9][0-9]*:[0-9]+")
CHECK = {
    # The existing local proof supports only this exit check. Entry and
    # coordinator identifiers describe future required helpers, not existing
    # coverage. Coordinator proof must include current revocation decisions.
    "exit": "exit_authenticated_trusttunnel_transfer",
    "entry": "entry_authenticated_transfer",
    "coordinator": "coordinator_current_legacy_and_device_authorization",
}
METADATA = {"version", "method", "node", "role", "trial", "candidate_sha256", "nonce"}
PROOF_FIELDS = {"nonce", "phase", "check", "running_sha256", "process", "boot_id", "continuous_seconds", "promoted"}


def _matches(pattern, value):
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def _trusted_bytes(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
            raise RolloutError("rollout inventory and known_hosts must be trusted local files")
        value = file.read(MAX_PIN_FILE + 1)
        if len(value) > MAX_PIN_FILE:
            raise RolloutError("oversized rollout inventory or known_hosts")
        return value


def _host(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253 or "%" in value or not value.isascii():
        raise RolloutError("invalid pinned destination name")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        lowered = value.lower()
        if all(HOST_LABEL.fullmatch(label) for label in lowered.split(".")):
            return lowered
        raise RolloutError("invalid pinned destination name") from None


def _endpoint_token(token):
    if token.startswith("["):
        match = re.fullmatch(r"\[([^]]+)\]:(\d{1,5})", token)
        if not match or not 1 <= int(match[2]) <= 65535:
            raise RolloutError("invalid exact host and port in known_hosts")
        return _host(match[1]), int(match[2])
    return _host(token), 22


def _known_keys(data):
    keys = {}
    revoked = {}
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeError as error:
        raise RolloutError("known_hosts must be UTF-8") from error
    for line in lines:
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        marker = words.pop(0) if words[0].startswith("@") else None
        if marker not in (None, "@revoked"):
            raise RolloutError("known_hosts must contain only direct pinned or revoked keys")
        if len(words) < 3 or words[1] not in SUPPORTED_KEYS:
            raise RolloutError("unsupported host key in curated known_hosts")
        algo = words[1].encode("ascii")
        try:
            raw = base64.b64decode(words[2], validate=True)
        except (binascii.Error, ValueError) as error:
            raise RolloutError("bad host key encoding") from error
        prefix = len(algo).to_bytes(4, "big") + algo
        if not raw.startswith(prefix) or not len(prefix) < len(raw) <= 32768:
            raise RolloutError("bad SSH host key representation")
        if words[1] == "ssh-ed25519" and (len(raw) != len(prefix) + 36 or raw[len(prefix):len(prefix)+4] != b"\0\0\0\x20"):
            raise RolloutError("invalid Ed25519 SSH host key")
        dst = revoked if marker else keys
        for token in words[0].split(","):
            endpoint = _endpoint_token(token)
            dst.setdefault(endpoint, set()).add(raw)
    return keys, revoked


def _fingerprint(raw):
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class Peer:
    node: str
    role: str
    host: str
    port: int
    account: str
    host_key: bytes
    baseline_sha256: str


@dataclass(frozen=True)
class Inventory:
    peers: tuple[Peer, ...]

    @classmethod
    def load(cls, inventory: Path, known_hosts: Path):
        document = _object(_read_json(io.BytesIO(_trusted_bytes(inventory))), {"version", "nodes"})
        nodes = document["nodes"]
        if type(document["version"]) is not int or document["version"] != 1 or not isinstance(nodes, list) or not 1 <= len(nodes) <= 100:
            raise RolloutError("invalid explicit node inventory")
        keys, revoked = _known_keys(_trusted_bytes(known_hosts))
        peers = []
        identifiers = set()
        destinations = set()
        keyset = set()
        fields = {"node", "role", "host", "port", "account", "host_key", "baseline_sha256"}
        for raw in nodes:
            item = _object(raw, fields)
            node, role, port = item["node"], item["role"], item["port"]
            if not _matches(IDENT, node) or node in identifiers or not isinstance(role, str) or role not in ROLES:
                raise RolloutError("unknown or duplicate inventory node")
            if type(port) is not int or not 1 <= port <= 65535 or not _matches(LOGIN, item["account"]):
                raise RolloutError("invalid dedicated rollout account or port")
            if not _matches(PIN, item["host_key"]) or not _matches(SHA256, item["baseline_sha256"]):
                raise RolloutError("inventory must pin host and baseline identities")
            endpoint = (_host(item["host"]), port)
            known = [key for key in keys.get(endpoint, set())
                     if hmac.compare_digest(_fingerprint(key), item["host_key"])]
            if len(known) != 1 or known[0] in revoked.get(endpoint, set()):
                raise RolloutError("exact inventory host pin is missing or revoked")
            if endpoint in destinations or known[0] in keyset:
                raise RolloutError("duplicate node endpoint or shared host identity")
            identifiers.add(node)
            destinations.add(endpoint)
            keyset.add(known[0])
            peers.append(Peer(node, role, *endpoint, item["account"], known[0], item["baseline_sha256"]))
        return cls(tuple(peers))


@dataclass(frozen=True)
class Negotiated:
    host: str
    port: int
    account: str
    host_key: bytes
    subsystem: str


class Channel(Protocol):
    peer: Negotiated

    def exchange(self, request: bytes, body: BinaryIO | None, response_limit: int) -> bytes:
        """Send the exact bounded body declared in request; bound all I/O."""


class PinnedTransport(Protocol):
    def open(self, peer: Peer, subsystem: str) -> ContextManager[Channel]:
        """Pin actual key before credentials; no PTY, shell or forwarding."""


def _decode(data):
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_CONTROL:
        raise RolloutError("invalid or oversized rollout control frame")
    return _read_json(io.BytesIO(data))


def decode_request(data):
    """Validate one framed control request; never execute it or use a shell.

    An eventual authorized receiver must bind node/role to its own allowlist,
    verify declared size/SHA-256 while streaming arm bytes, ensure no unrelated
    trial is active, and derive status from guard and promotion evidence.
    Explicit replay/idempotence handling remains the receiver's responsibility.
    """
    doc = _object(_decode(data), METADATA | {"body_bytes"})
    method, size, role = doc["method"], doc["body_bytes"], doc["role"]
    if type(doc["version"]) is not int or doc["version"] != 1 or method not in ("arm", "observe"):
        raise RolloutError("unsupported rollout RPC")
    if not isinstance(role, str) or role not in ROLES or not _matches(IDENT, doc["node"]) or \
            not _matches(TRIAL_ID, doc["trial"]) or not _matches(SHA256, doc["candidate_sha256"]) or \
            not _matches(NONCE, doc["nonce"]):
        raise RolloutError("invalid rollout RPC identity")
    if type(size) is not int or (method == "observe" and size != 0) or \
            (method == "arm" and not 1 <= size <= MAX_ARTIFACT):
        raise RolloutError("invalid framed rollout body length")
    return doc


class RemoteGuardProtocol:
    """An Adapter against an already provisioned authenticated service channel."""

    def __init__(self, plan: Plan, inventory: Inventory, transport: PinnedTransport):
        if tuple((n.id, n.role) for n in plan.nodes) != tuple((p.node, p.role) for p in inventory.peers):
            raise RolloutError("rollout plan order/roles do not match the explicit inventory")
        if any(node.candidate.sha256 == peer.baseline_sha256 for node, peer in zip(plan.nodes, inventory.peers)):
            raise RolloutError("rollout candidate must differ from pinned baseline")
        self.nodes = {n.id:(n,p) for n,p in zip(plan.nodes, inventory.peers)}
        self.transport = transport
        binding = [dict(node=p.node,role=p.role,host=p.host,port=p.port,account=p.account,
                        host_key=_fingerprint(p.host_key), baseline_sha256=p.baseline_sha256)
                   for p in inventory.peers]
        digest = hashlib.sha256(_canonical(dict(manifest=plan.sha256,pinned_inventory=binding))).hexdigest()
        self._bound_plan = replace(plan,sha256=digest)

    def run(self, state_dir: Path, **timing):
        """Journal the pinned inventory with the artifact plan; do not bypass this wrapper."""
        return run(self._bound_plan, self, state_dir, **timing)

    def reconcile(self, state_dir: Path):
        return reconcile_unknown(self._bound_plan, self, state_dir)

    def retire(self, state_dir: Path):
        return retire_reverted(self._bound_plan, self, state_dir)

    def _call(self, node, trial, method, body=None, size=0):
        entry = self.nodes.get(node.id)
        if entry is None or entry[0] != node:
            raise RolloutError("node or candidate missing from verified rollout plan")
        peer = entry[1]
        request = dict(version=1, method=method, node=peer.node, role=peer.role, trial=trial,
                       candidate_sha256=node.candidate.sha256, nonce=secrets.token_hex(32),
                       body_bytes=size)
        payload = _canonical(request)
        decode_request(payload)
        with self.transport.open(peer, SUBSYSTEM) as channel:
            actual = channel.peer
            if (
                not isinstance(actual, Negotiated) or not isinstance(actual.host_key, bytes) or type(actual.port) is not int
                or (actual.host, actual.port, actual.account, actual.subsystem) !=
                   (peer.host, peer.port, peer.account, SUBSYSTEM)
                or not hmac.compare_digest(peer.host_key, actual.host_key)
            ):
                raise RolloutError("negotiated peer does not match the pinned destination")
            raw = channel.exchange(payload, body, MAX_CONTROL)
        reply = _object(_decode(raw), METADATA | {"state", "proof"})
        if any(type(reply[k]) is not type(request[k]) or reply[k] != request[k] for k in METADATA):
            raise RolloutError("rollout reply does not match this request")
        state = reply["state"]
        if not isinstance(state, str) or state not in STATES:
            raise RolloutError("unexpected rollout state")
        if method == "arm":
            if state not in (ACTIVE - {"restoring", "awaiting-restore-proof"}) or reply["proof"] is not None:
                raise RolloutError("arm outcome was not confirmed")
        elif state in ("accepted", "reverted"):
            self._proof(peer, request, state, reply["proof"])
        elif reply["proof"] is not None:
            raise RolloutError("unexpected terminal proof in non-success record")
        return Observation(reply["node"], reply["trial"], reply["candidate_sha256"], state)

    @staticmethod
    def _proof(peer, request, state, proof):
        proof = _object(proof, PROOF_FIELDS)
        accepted = state == "accepted"
        digest = request["candidate_sha256"] if accepted else peer.baseline_sha256
        if (
            proof["nonce"] != request["nonce"]
            or proof["check"] != CHECK[peer.role]
            or proof["phase"] != ("candidate" if accepted else "restored")
            or proof["running_sha256"] != digest
            or not _matches(PROCESS, proof["process"])
            or not _matches(BOOT, proof["boot_id"])
            or type(proof["continuous_seconds"]) is not int
            or proof["continuous_seconds"] < (3600 if accepted else 0)
            or proof["promoted"] is not accepted
        ):
            raise RolloutError("missing fresh, exact role-specific guard and artifact proof")
        # This is peer attestation over a fresh pinned channel request,
        # not independent verification of the server/helper. The helper
        # must perform functional traffic for this request, not replay it.

    def arm(self, node: Node, trial_id: str, candidate: BinaryIO) -> None:
        size = candidate.seek(0, os.SEEK_END)
        candidate.seek(0)
        self._call(node, trial_id, "arm", candidate, size)

    def observe(self, node: Node, trial_id: str) -> Observation:
        try:
            return self._call(node, trial_id, "observe")
        except (OSError, ValueError, TypeError, RuntimeError, KeyError):
            return Observation("", "", "", "unknown")
