"""Garlic serialized release controller for a single designated Linux operator host.

An operator-owned adapter is required. This module does not execute a network
transport, read credentials, or infer acceptance from a process merely existing.
Every cooperating invocation must use the same private state directory on the
same host. The flock is not a distributed lock; do not run on a second host.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import stat
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Protocol


IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
SHA256 = re.compile(r"[a-f0-9]{64}")
TRIAL_ID = re.compile(r"[a-f0-9]{32}")
ROLES = {"entry", "exit", "coordinator"}
ACTIVE = {"armed", "activating", "watching", "restoring", "awaiting-restore-proof"}
HALT = {"reverted", "failed", "rollback-unverified", "rollback-failed", "unknown"}
STATES = ACTIVE | HALT | {"accepted"}
JOURNAL_STATES = HALT | {"starting", "accepted"}


class RolloutError(RuntimeError):
    """Controller refused to deploy or stopped without accepting all nodes."""


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RolloutError("duplicate JSON field")
        result[key] = value
    return result


def _read_json(stream):
    try:
        return json.load(stream, object_pairs_hook=_pairs)
    except (ValueError, UnicodeError) as error:
        raise RolloutError("invalid rollout JSON") from error


def _object(value, required):
    if not isinstance(value, dict) or set(value) != set(required):
        raise RolloutError("unexpected rollout fields")
    return value


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Candidate:
    path: Path
    sha256: str

    @contextmanager
    def open(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            stream = os.fdopen(fd, "rb")
        except OSError as error:
            raise RolloutError("cannot open the candidate artifact") from error
        with stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise RolloutError("candidate is not a regular file")
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            if not hmac.compare_digest(digest.hexdigest(), self.sha256):
                raise RolloutError("candidate digest does not match the manifest")
            stream.seek(0)
            yield stream


@dataclass(frozen=True)
class Node:
    id: str
    role: str
    candidate: Candidate


@dataclass(frozen=True)
class Plan:
    release_id: str
    sha256: str
    nodes: tuple[Node, ...]

    @classmethod
    def load(cls, manifest: Path):
        manifest = manifest.resolve(strict=True)
        with manifest.open("rb") as stream:
            doc = _object(_read_json(stream), {"version", "release_id", "nodes"})
        if type(doc["version"]) is not int or doc["version"] != 1 or not _matches(IDENT, doc["release_id"]):
            raise RolloutError("invalid release manifest identity")
        entries = doc["nodes"]
        if not isinstance(entries, list) or not 1 <= len(entries) <= 100:
            raise RolloutError("an ordered manifest must specify 1–100 nodes")
        names = set()
        nodes = []
        for raw in entries:
            node = _object(raw, {"id", "role", "artifact", "sha256"})
            if not _matches(IDENT, node["id"]) or node["id"] in names:
                raise RolloutError("invalid or duplicate node id")
            if not isinstance(node["role"], str) or node["role"] not in ROLES:
                raise RolloutError("unrecognized node role")
            if not _matches(SHA256, node["sha256"]):
                raise RolloutError("expected a lowercase SHA-256 digest")
            source = node["artifact"]
            if not isinstance(source, str) or not source or "\\" in source or "\0" in source:
                raise RolloutError("artifact must be a relative file path")
            rel = PurePosixPath(source)
            if rel.is_absolute() or ".." in rel.parts or not rel.parts:
                raise RolloutError("artifact is outside the manifest directory")
            try:
                local = manifest.parent.joinpath(*rel.parts)
                if local.is_symlink() or not local.resolve().is_relative_to(manifest.parent):
                    raise RolloutError("artifact links must not escape the manifest directory")
            except (OSError, ValueError, RuntimeError) as error:
                raise RolloutError("cannot validate candidate path") from error
            names.add(node["id"])
            nodes.append(Node(node["id"], node["role"], Candidate(local, node["sha256"])))
        return cls(doc["release_id"], hashlib.sha256(_canonical(doc)).hexdigest(), tuple(nodes))


@dataclass(frozen=True)
class Observation:
    node_id: str
    trial_id: str
    candidate_sha256: str
    state: str


class Adapter(Protocol):
    """Trusted, bounded-I/O deployment adapter provided by the operator.

    arm must bind node, trial and exact uploaded bytes (verifying SHA-256 at
    the target before activation), reject any unrelated active trial and
    preserve the previous immutable binary. Candidate bytes are valid only for
    the duration of arm. observe must derive identity from the actual trial,
    not create it from its arguments. Only return accepted after the node
    authenticates the wanted build and verifies required real traffic/health.
    Reverted means verified previous identity *and* restored traffic.
    """

    def arm(self, node: Node, trial_id: str, candidate: BinaryIO) -> None: ...

    def observe(self, node: Node, trial_id: str) -> Observation: ...


def _private_file(fd, mode):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RolloutError(f"{mode} must be a private controller-owned regular file")


@contextmanager
def _locked(state_dir: Path):
    state_dir.mkdir(mode=0o700, exist_ok=True)
    parent = os.open(state_dir.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    directory = os.open(state_dir, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise RolloutError("controller state directory must be private and controller-owned")
        lock = os.open(
            "controller.lock",
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
            dir_fd=directory,
        )
        try:
            _private_file(lock, "lock")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RolloutError("another rollout controller holds the lock") from error
            yield directory
        finally:
            os.close(lock)
    finally:
        os.close(directory)


def _load(directory):
    try:
        fd = os.open("rollouts.json", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    except FileNotFoundError:
        return {"version": 1, "active": None, "releases": {}}
    with os.fdopen(fd, "rb") as stream:
        _private_file(stream.fileno(), "journal")
        doc = _object(_read_json(stream), {"version", "active", "releases"})
    if type(doc["version"]) is not int or doc["version"] != 1 or not isinstance(doc["releases"], dict):
        raise RolloutError("invalid controller journal")
    releases = doc["releases"]
    active = doc["active"]
    if active is not None and (not _matches(IDENT, active) or active not in releases):
        raise RolloutError("invalid active release")
    for label, item in releases.items():
        release = _object(item, {"digest", "size", "steps", "retired"})
        size, steps = release["size"], release["steps"]
        if not _matches(IDENT, label) or not _matches(SHA256, release["digest"]):
            raise RolloutError("invalid journal release")
        if type(size) is not int or not isinstance(steps, list) or not 0 <= len(steps) <= size <= 100 or size < 1:
            raise RolloutError("invalid journal progress")
        nodes = set()
        trials = set()
        for index, step in enumerate(steps):
            _object(step, {"node", "trial", "state"})
            node, trial, state = step["node"], step["trial"], step["state"]
            if not _matches(IDENT, node) or not _matches(TRIAL_ID, trial) or node in nodes or trial in trials:
                raise RolloutError("invalid journal trial identity")
            if not isinstance(state, str) or state not in JOURNAL_STATES or (index < len(steps)-1 and state != "accepted"):
                raise RolloutError("invalid journal state sequence")
            nodes.add(node)
            trials.add(trial)
        retired = release["retired"]
        if type(retired) is not bool or retired and (not steps or steps[-1]["state"] != "reverted"):
            raise RolloutError("invalid retired release")
        if (_complete(release) or retired) == (label == active):
            raise RolloutError("release does not match exclusive journal ownership")
    return doc


def _save(directory, value):
    # Same-directory replacement covers process crashes; fsync file and parent
    # cover process/host restarts on a durable local filesystem.
    token = f".journal-{uuid.uuid4().hex}.tmp"
    fd = os.open(token, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(_canonical(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(token, "rollouts.json", src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(token, dir_fd=directory)
        except FileNotFoundError:
            pass


def _complete(release):
    return len(release["steps"]) == release["size"] and all(s["state"] == "accepted" for s in release["steps"])


def _existing(doc, plan):
    release = doc["releases"].get(plan.release_id)
    if release is None:
        return None
    if release["digest"] != plan.sha256 or release["size"] != len(plan.nodes):
        raise RolloutError("release id already journaled with a different manifest")
    if any(step["node"] != plan.nodes[i].id for i, step in enumerate(release["steps"])):
        raise RolloutError("journal does not match manifest order")
    return release


def _observe(adapter, node, trial_id):
    observed = adapter.observe(node, trial_id)
    if (
        not isinstance(observed, Observation)
        or observed.node_id != node.id
        or observed.trial_id != trial_id
        or observed.candidate_sha256 != node.candidate.sha256
        or not isinstance(observed.state, str)
        or observed.state not in STATES
    ):
        return "unknown"
    return observed.state


def _wait(adapter, node, trial_id, timeout, interval, clock, sleep):
    deadline = clock() + timeout
    while True:
        state = _observe(adapter, node, trial_id)
        now = clock()
        if now >= deadline:
            return "unknown"
        if state not in ACTIVE:
            return state
        sleep(min(interval, deadline - now))


def _preflight(nodes):
    done = set()
    for node in nodes:
        if node.candidate not in done:
            with node.candidate.open():
                pass
            done.add(node.candidate)


def run(plan: Plan, adapter: Adapter, state_dir: Path, *,
        timeout: float = 3900, interval: float = 2,
        clock=time.monotonic, sleep=time.sleep) -> tuple[str, ...]:
    """Run in order; halt durably unless the current node is accepted.

    After process interruption a starting node is observed, never rearmed.
    A recorded unknown is sticky until explicit reconcile_unknown. Other
    terminal failures are sticky and require an operator intervention.
    """
    if not math.isfinite(timeout) or not math.isfinite(interval) or interval <= 0 or timeout <= 0:
        raise RolloutError("invalid controller timing")
    with _locked(state_dir) as directory:
        doc = _load(directory)
        release = _existing(doc, plan)
        if release is not None and _complete(release):
            return tuple(node.id for node in plan.nodes)
        if release is not None and release["retired"]:
            raise RolloutError("release was retired after a confirmed rollback")
        if doc["active"] not in (None, plan.release_id):
            raise RolloutError("another release is active or stopped pending reconciliation")
        if release is None:
            _preflight(plan.nodes)
            release = {"digest": plan.sha256, "size": len(plan.nodes), "steps": [], "retired": False}
            doc["releases"][plan.release_id] = release
            doc["active"] = plan.release_id
            _save(directory, doc)
        steps = release["steps"]
        if steps and steps[-1]["state"] in HALT:
            raise RolloutError(f"release stopped at {steps[-1]['node']}: {steps[-1]['state']}")
        index = len(steps) - int(bool(steps and steps[-1]["state"] == "starting"))
        for i in range(index, len(plan.nodes)):
            node = plan.nodes[i]
            if i < len(steps):
                step = steps[i]
            else:
                with node.candidate.open() as candidate:
                    step = {"node": node.id, "trial": uuid.uuid4().hex, "state": "starting"}
                    steps.append(step)
                    _save(directory, doc)  # persist intent before calling the adapter
                    try:
                        adapter.arm(node, step["trial"], candidate)
                    except Exception:
                        # Arming could have succeeded before an error or broken link.
                        step["state"] = "unknown"
                        _save(directory, doc)
                        raise RolloutError(f"release stopped at {node.id}: arm result unknown") from None
            try:
                state = _wait(adapter, node, step["trial"], timeout, interval, clock, sleep)
            except Exception:
                state = "unknown"
            step["state"] = state
            if _complete(release):
                doc["active"] = None
            _save(directory, doc)
            if state != "accepted":
                raise RolloutError(f"release stopped at {node.id}: {state}")
        return tuple(node.id for node in plan.nodes)


def reconcile_unknown(plan: Plan, adapter: Adapter, state_dir: Path) -> str:
    """Explicitly re-check a stopped trial without arming or advancing."""
    with _locked(state_dir) as directory:
        doc = _load(directory)
        release = _existing(doc, plan)
        if doc["active"] != plan.release_id or not release or not release["steps"]:
            raise RolloutError("no active trial to reconcile")
        step = release["steps"][-1]
        if step["state"] != "unknown":
            raise RolloutError("only a recorded unknown trial can be reconciled")
        node = plan.nodes[len(release["steps"]) - 1]
        try:
            state = _observe(adapter, node, step["trial"])
        except Exception:
            state = "unknown"
        if state in ACTIVE or state == "unknown":
            return "unknown"
        step["state"] = state
        if _complete(release):
            doc["active"] = None
        _save(directory, doc)
        return state

def retire_reverted(plan: Plan, adapter: Adapter, state_dir: Path) -> None:
    """Close a reverted release only after re-verifying the exact rollback.

    This never re-arms any node and keeps all previous journal records.
    A rollback that cannot be verified must be investigated separately.
    """
    with _locked(state_dir) as directory:
        doc = _load(directory)
        release = _existing(doc, plan)
        if doc["active"] != plan.release_id or not release or not release["steps"]:
            raise RolloutError("no active trial to retire")
        step = release["steps"][-1]
        node = plan.nodes[len(release["steps"]) - 1]
        if step["state"] != "reverted":
            raise RolloutError("only a recorded, verified rollback can be retired")
        try:
            state = _observe(adapter, node, step["trial"])
        except Exception:
            state = "unknown"
        if state != "reverted":
            raise RolloutError("could not re-verify the rollback")
        release["retired"] = True
        doc["active"] = None
        _save(directory, doc)
