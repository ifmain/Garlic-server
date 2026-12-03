"""Isolated receiver for Garlic's fixed rollout protocol.

No listener, CLI, SSH process, shell, or live-service implementation is
provided. The caller/host key context is supplied by a *local test harness*,
not decoded from requests. A future authorized transport must independently
authenticate the operator and provision a backend that enforces the expected
baseline before arming. Constructing this receiver does not enable it.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from pathlib import Path
from tempfile import SpooledTemporaryFile
from typing import BinaryIO, Protocol

import guard
from fleet_rollout import ACTIVE, HALT, IDENT, ROLES, SHA256, STATES, TRIAL_ID, Node, RolloutError, _canonical, _locked, _object
from fleet_role_checks import RoleProofs
from local_fleet_guard import LocalGuardAdapter, _credentials_free_launch, _open_private_dir, _read
from local_trial_promotion import SystemdUser, promote
from remote_fleet_protocol import (
    BOOT, CHECK, LOGIN, MAX_CONTROL, MAX_ARTIFACT, METADATA, PIN, PROCESS, _decode,
    _trusted_bytes, decode_request,
)


UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,99}\.service")
POLICY_FIELDS = {
    "version", "node", "role", "unit", "candidate_sha256", "baseline_sha256",
    "operator_account", "operator_key_sha256",
}
MARKER = "receiver.json"
RECORD_LIMIT = 100
UNIT_STATES = ACTIVE | HALT | {"starting", "accepted"}


def _match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


@dataclass(frozen=True)
class ReceiverPolicy:
    node: str
    role: str
    unit: str
    candidate_sha256: str
    baseline_sha256: str
    operator_account: str
    operator_key_sha256: str

    def __post_init__(self):
        if (
            not _match(IDENT,self.node) or not isinstance(self.role,str) or self.role not in ROLES or
            not _match(UNIT,self.unit) or not _match(SHA256,self.candidate_sha256) or
            not _match(SHA256,self.baseline_sha256) or self.candidate_sha256 == self.baseline_sha256 or
            not _match(LOGIN,self.operator_account) or not _match(PIN,self.operator_key_sha256)
        ):
            raise RolloutError("invalid operator-provisioned receiver policy")

    @property
    def id(self):
        """Name expected by the local role-proof dispatcher."""
        return self.node

    @classmethod
    def load(cls, path: Path):
        document = _object(_decode(_trusted_bytes(path)), POLICY_FIELDS)
        version = document.pop("version")
        if type(version) is not int or version != 1:
            raise RolloutError("invalid receiver policy schema")
        # The version is not an execution knob; only the exact schema above
        # is supported. The caller cannot specify arguments or filesystem paths.
        return cls(**document)

    def binding(self):
        return hashlib.sha256(_canonical(vars(self))).hexdigest()


@dataclass(frozen=True)
class IsolatedCaller:
    account: str
    key_sha256: str
    isolated: bool = False


@dataclass(frozen=True)
class Receipt:
    node: str
    role: str
    unit: str
    trial: str
    candidate_sha256: str
    baseline_sha256: str
    state: str
    process: str | None = None
    boot_id: str | None = None
    running_sha256: str | None = None
    continuous_seconds: int | None = None
    promoted: bool | None = None


class Backend(Protocol):
    """Test backend boundary; no default implementation.

    Arm must compare the approved *running* baseline digest and service
    identity under a local activation lock before any service changes. Only
    activate the already verified candidate bytes bound to this policy/trial.
    Observe must derive a receipt from persisted and live guard evidence,
    never fill identity from unchecked request fields. The authorized site's
    receipt still needs a fresh, provisioned functional probe on this call.
    """

    def arm(self, policy: ReceiverPolicy, trial: str, binary: BinaryIO) -> Receipt: ...
    def observe(self, policy: ReceiverPolicy, trial: str) -> Receipt: ...


def _new_journal():
    return {"version":1,"current":None,"records":{}}


def _load(fd):
    try:
        state = _object(_read(fd, MARKER, json=True), {"version","current","records"})
    except FileNotFoundError:
        return _new_journal()
    records = state["records"]
    if (type(state["version"]) is not int or state["version"] != 1 or not isinstance(records,dict) or
            not 1 <= len(records) <= RECORD_LIMIT or not _match(TRIAL_ID,state["current"]) or
            state["current"] not in records):
        raise RolloutError("invalid receiver replay journal")
    for trial, record in records.items():
        _object(record, {"binding","state","next_baseline"})
        if (not _match(TRIAL_ID,trial) or not _match(SHA256,record["binding"]) or
            not isinstance(record["state"],str) or record["state"] not in UNIT_STATES):
            raise RolloutError("invalid receiver trial record")
        baseline = record["next_baseline"]
        if record["state"] in ("accepted","reverted"):
            if not _match(SHA256,baseline):
                raise RolloutError("invalid receiver baseline chain")
        elif baseline is not None:
            raise RolloutError("invalid unresolved baseline")
        if trial != state["current"] and record["state"] not in ("accepted","reverted"):
            raise RolloutError("receiver replay journal has multiple unresolved trials")
    return state


def _matches(policy, trial, receipt):
    return (
        isinstance(receipt,Receipt) and isinstance(receipt.state,str) and receipt.state in STATES and
        (receipt.node,receipt.role,receipt.unit,receipt.trial,receipt.candidate_sha256,receipt.baseline_sha256) ==
        (policy.node,policy.role,policy.unit,trial,policy.candidate_sha256,policy.baseline_sha256)
    )


class LocalRolloutReceiver:
    def __init__(self, state_dir: Path, policy: ReceiverPolicy, backend: Backend,
                 role_proofs: RoleProofs, *, enable_isolated_dispatch=False):
        if not isinstance(policy,ReceiverPolicy) or not isinstance(role_proofs,RoleProofs):
            raise RolloutError("provide an explicit receiver policy and local role-proof registry")
        self.state_dir = state_dir
        self.policy = policy
        self.backend = backend
        self.role_proofs = role_proofs
        self.enable_isolated_dispatch = enable_isolated_dispatch is True

    def _authorize(self, caller):
        if (
            not self.enable_isolated_dispatch or not isinstance(caller,IsolatedCaller) or caller.isolated is not True
            or caller.account != self.policy.operator_account or not _match(PIN,caller.key_sha256)
            or not hmac.compare_digest(caller.key_sha256,self.policy.operator_key_sha256)
        ):
            raise RolloutError("isolated operator identity not authorized")

    def _save(self, doc):
        guard.atomic_write(self.state_dir/MARKER, _canonical(doc).decode("ascii")+"\n")

    @staticmethod
    def _reply(request, status, proof=None):
        data = dict((k,request[k]) for k in METADATA)
        data.update(state=status,proof=proof)
        answer = _canonical(data)
        if len(answer) > MAX_CONTROL:
            raise RolloutError("oversized receiver reply")
        return answer

    def _body(self, source, size, destination):
        if source is None or not 1 <= size <= MAX_ARTIFACT:
            raise RolloutError("arm requires a finite framed candidate body")
        digest = hashlib.sha256()
        pending = size
        while pending:
            data = source.read(min(pending,1024*1024))
            if type(data) is not bytes or not 0 < len(data) <= pending:
                raise RolloutError("candidate body length does not match request")
            pending -= len(data)
            destination.write(data)
            digest.update(data)
        if source.read(1) != b"" or not hmac.compare_digest(digest.hexdigest(), self.policy.candidate_sha256):
            raise RolloutError("candidate body does not match operator-approved artifact")
        destination.seek(0)

    def handle_local(self, caller: IsolatedCaller, control: bytes, body: BinaryIO | None):
        """Handle one complete frame supplied by an isolated in-process harness."""
        self._authorize(caller)
        req = decode_request(control)
        policy = self.policy
        if (req["node"],req["role"],req["candidate_sha256"]) != (
                policy.node,policy.role,policy.candidate_sha256):
            raise RolloutError("request is outside the operator-provisioned release manifest")
        if req["method"] == "observe" and body is not None:
            raise RolloutError("observe must not carry a body")
        with _locked(self.state_dir) as fd:
            doc = _load(fd)
            if req["method"] == "arm":
                return self._arm(doc,req,body)
            return self._observe(doc,req)

    def _arm(self, doc, req, body):
        policy = self.policy
        trial = req["trial"]
        records = doc["records"]
        prior = records.get(doc["current"])
        if trial in records:
            raise RolloutError("this trial has already received arm; observe instead")
        if len(records) >= RECORD_LIMIT:
            raise RolloutError("receiver journal retention limit reached; archive offline")
        if prior and (
            prior["state"] not in ("accepted","reverted") or prior["next_baseline"] != policy.baseline_sha256
        ):
            raise RolloutError("local unit has an unresolved trial or unexpected previous release")
        with SpooledTemporaryFile(max_size=2*1024*1024,mode="w+b",dir=self.state_dir) as payload:
            self._body(body, req["body_bytes"], payload)
            current = {"binding":policy.binding(),"state":"starting","next_baseline":None}
            records[trial] = current
            doc["current"] = trial
            self._save(doc)
            try:
                result = self.backend.arm(policy,trial,payload)
                if not _matches(policy,trial,result) or result.state not in ("armed","activating","watching"):
                    raise RolloutError("arm did not confirm the exact bound trial")
                current["state"] = result.state
                self._save(doc)
                return self._reply(req,result.state)
            except (OSError,ValueError,TypeError,RuntimeError,KeyError):
                # A failure can arrive after activation. Never retry arm.
                current["state"] = "unknown"
                self._save(doc)
                return self._reply(req,"unknown")

    def _terminal(self, result, req):
        if result.state not in ("accepted","reverted"):
            return None
        accepted = result.state == "accepted"
        phase = "candidate" if accepted else "restored"
        expected = self.policy.candidate_sha256 if accepted else self.policy.baseline_sha256
        if (result.running_sha256 != expected or not _match(PROCESS,result.process) or
            not _match(BOOT,result.boot_id) or type(result.continuous_seconds) is not int or
            result.continuous_seconds < (3600 if accepted else 0) or result.promoted is not accepted):
            return None
        check = self.role_proofs.check(self.policy,phase)
        if check != CHECK[self.policy.role]:
            return None
        return dict(nonce=req["nonce"],phase=phase,check=check,running_sha256=expected,
                    process=result.process,boot_id=result.boot_id,continuous_seconds=result.continuous_seconds,
                    promoted=accepted)

    def _observe(self, doc, req):
        trial = req["trial"]
        current = doc["records"].get(trial)
        if doc["current"] != trial or current is None or current["binding"] != self.policy.binding():
            return self._reply(req,"unknown")
        try:
            result = self.backend.observe(self.policy,trial)
            if not _matches(self.policy,trial,result):
                return self._reply(req,"unknown")
            if current["state"] in ("accepted","reverted") and result.state != current["state"]:
                return self._reply(req,"unknown")
            if result.state in ("accepted","reverted"):
                proof = self._terminal(result,req)
                if proof is None:
                    return self._reply(req,"unknown")
                current["state"] = result.state
                current["next_baseline"] = result.running_sha256
                self._save(doc)
                return self._reply(req,result.state,proof)
            if current["state"] not in ("accepted","reverted"):
                current["state"] = result.state
                self._save(doc)
            else:
                return self._reply(req,"unknown")
            return self._reply(req,result.state)
        except (OSError,ValueError,TypeError,RuntimeError,KeyError):
            return self._reply(req,"unknown")

class IsolatedGuardBackend:
    """Bind the receiver to v2 guard and promotion in an isolated harness.

    This rejects the ordinary local systemd launchers: a harness must pass
    its own sandboxed launch and service backend. It never opens a channel.
    """

    def __init__(self, adapter: LocalGuardAdapter, node: Node, user_units: Path, systemd_backend):
        if (not isinstance(adapter,LocalGuardAdapter) or adapter.launch is _credentials_free_launch or
                systemd_backend is None or isinstance(systemd_backend,SystemdUser)):
            raise RolloutError("the receiver requires isolated launch and local service test adapters")
        self.adapter = adapter
        self.node = node
        self.user_units = user_units
        self.systemd_backend = systemd_backend

    def _scope(self, policy, trial):
        node = self.node
        if (node.id,node.role,node.candidate.sha256) != (policy.node,policy.role,policy.candidate_sha256):
            raise RolloutError("receiver policy does not match provisioned guard node")
        directory,target = self.adapter._trial(node,trial)
        if target.unit != policy.unit:
            raise RolloutError("receiver policy does not match provisioned service unit")
        return directory,target

    def arm(self, policy, trial, binary):
        self._scope(policy,trial)
        self.adapter.arm(self.node,trial,binary,expected_baseline_sha256=policy.baseline_sha256)
        return self.observe(policy,trial)

    def observe(self, policy, trial):
        directory,target = self._scope(policy,trial)
        status = self.adapter.observe(self.node,trial)
        fd = _open_private_dir(directory)
        try:
            sample = self.adapter._sample(fd,directory,target,self.node,trial)
            cfg,state = sample.config,sample.state
            if cfg.get("previous_sha256") != policy.baseline_sha256 or status.state != state:
                raise RolloutError("guard status is stale or from an unrelated baseline")
            fields = dict(node=cfg["node_id"],role=target.role,unit=cfg["unit"],
                          trial=cfg["trial_id"],candidate_sha256=cfg["candidate_sha256"],
                          baseline_sha256=cfg["previous_sha256"],state=state)
            if state not in ("accepted","reverted"):
                return Receipt(**fields)
            accepted = state == "accepted"
            if accepted:
                promote(self.adapter,self.node,trial,self.user_units,backend=self.systemd_backend)
            phase = "candidate" if accepted else "restored"
            process = self.adapter.identity(cfg,phase)
            boot = self.adapter.boot()
            if not self.adapter._proof_marker(fd,sample,phase,process,boot):
                raise RolloutError("guard terminal evidence is no longer current")
            marker = _read(fd,"good" if accepted else "restored-good",json=True)
            return Receipt(**fields,process=process,boot_id=boot,
                           running_sha256=cfg["candidate_sha256" if accepted else "previous_sha256"],
                           continuous_seconds=int(marker["last"]-marker["since"]) if accepted else 0,
                           promoted=accepted)
        finally:
            os.close(fd)
