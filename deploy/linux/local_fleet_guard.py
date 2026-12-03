"""Connect the Garlic fleet controller to guard v2 on one Linux host.

An operator provides an authenticated functional proof for each local unit and
its previous version. The default launcher invokes only the local arm.py
helper. This adapter does not contain a network transport or credential
handling. Always call it under fleet_rollout's designated controller lock.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable

import guard
import local_trial_proof
from fleet_rollout import IDENT, SHA256, STATES, TRIAL_ID, Node, Observation, RolloutError, _read_json


UNIT = re.compile(r"[A-Za-z0-9._@-]+\.service")
BOOT = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
PROCESS = re.compile(r"[1-9][0-9]*:[0-9]+")
LIMIT = 64 * 1024


@dataclass(frozen=True)
class LocalTarget:
    unit: str
    role: str


@dataclass(frozen=True)
class TrialFiles:
    config: dict
    state: str


def _open_private_dir(path, *, validate=True):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    if validate:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            os.close(fd)
            raise RolloutError("guard trial directory must be private and operator-owned")
    return fd


def _read(fd, name, *, json=False):
    mode = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(name, mode, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size > LIMIT:
            raise RolloutError("unsafe guard trial record")
        data = stream.read(LIMIT+1)
        if len(data) > LIMIT:
            raise RolloutError("oversized guard trial record")
        if not json:
            return data.decode("utf-8")
        import io
        return _read_json(io.BytesIO(data))


def _number(value):
    return type(value) in (float, int) and math.isfinite(value)


def _identifier(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _credentials_free_launch(trial, args):
    # The allowlisted local helper keeps control of arguments. Never interpret
    # manifest or status values as search paths or shell syntax.
    subprocess.run([sys.executable, "-E", "-s", "-B", str(trial/"arm.py"), *args],
                   cwd=trial, stdin=subprocess.DEVNULL, check=True, timeout=110)


class LocalGuardAdapter:
    def __init__(self, trials: Path, targets: dict[str, LocalTarget],
                 proof: Callable[[Node, str], bool], *,
                 launch=_credentials_free_launch,
                 identity=guard.running_identity, boot=guard.boot_id):
        """proof(node, phase) must perform authenticated endpoint and workload I/O.

        Require bounded proof calls. A false result prevents a heartbeat or a
        terminal-success observation. Dependency injection exists for isolated
        tests; never install a fake proof or identity on a live adapter.
        """
        if not trials.is_absolute() or trials.is_symlink():
            raise RolloutError("supply an absolute private guard trials directory")
        self.trials = trials.resolve(strict=True)
        fd = _open_private_dir(self.trials)
        os.close(fd)
        self.targets = dict(targets)
        all_units = set()
        for name, target in self.targets.items():
            if not _identifier(IDENT, name) or not isinstance(target, LocalTarget) or not _identifier(UNIT, target.unit):
                raise RolloutError("invalid provisioned local unit")
            if target.unit in all_units:
                raise RolloutError("a local unit must not represent multiple fleet nodes")
            all_units.add(target.unit)
        self.proof = proof
        self.launch = launch
        self.identity = identity
        self.boot = boot

    def _trial(self, node, trial_id):
        if not _identifier(IDENT, node.id) or not _identifier(TRIAL_ID, trial_id):
            raise RolloutError("invalid guard trial identity")
        unit = self.targets.get(node.id)
        if unit is None or unit.role != node.role:
            raise RolloutError("node role does not match the provisioned local target")
        return self.trials / f"{node.id}-{trial_id}", unit

    def arm(self, node: Node, trial_id: str, candidate: BinaryIO, *,
            expected_baseline_sha256: str | None = None) -> None:
        if expected_baseline_sha256 is not None and not _identifier(SHA256, expected_baseline_sha256):
            raise RolloutError("invalid approved baseline digest")
        trial, target = self._trial(node, trial_id)
        trial.mkdir(mode=0o700, exist_ok=False)
        parent_fd = _open_private_dir(self.trials)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        # New private directory and no overwrite. A host/process failure is
        # recovered through the controller's existing durable starting intent,
        # not by retrying a possibly successful service activation.
        helpers = Path(__file__).resolve().parent
        for helper in ("arm.py", "guard.py"):
            guard.atomic_write(trial/helper, (helpers/helper).read_text(encoding="utf-8"))
        digest = hashlib.sha256()
        staged = trial / "candidate"
        fd = os.open(staged, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            for part in iter(lambda: candidate.read(1024 * 1024), b""):
                stream.write(part)
                digest.update(part)
            stream.flush()
            if digest.hexdigest() != node.candidate.sha256:
                raise RolloutError("candidate bytes changed during staging")
            os.fchmod(stream.fileno(), 0o500)
            os.fsync(stream.fileno())
        trial_fd = _open_private_dir(trial)
        try:
            os.fsync(trial_fd)
        finally:
            os.close(trial_fd)
        args = [
            target.unit, str(staged), target.role,
            "--trial-id", trial_id, "--node-id", node.id,
            "--candidate-sha256", node.candidate.sha256,
        ]
        if expected_baseline_sha256 is not None:
            args += ["--previous-sha256", expected_baseline_sha256]
        self.launch(trial, args)

    def _sample(self, fd, trial, target, node, trial_id):
        cfg, state = _read(fd, "config.json", json=True), _read(fd, "event")
        if (
            not isinstance(cfg, dict) or type(cfg.get("version")) is not int or cfg["version"] != 2
            or cfg.get("node_id") != node.id or cfg.get("trial_id") != trial_id
            or cfg.get("candidate_sha256") != node.candidate.sha256 or cfg.get("unit") != target.unit
            or cfg.get("candidate") != str(trial/"candidate") or not _identifier(SHA256, cfg.get("previous_sha256"))
            or not isinstance(cfg.get("previous"), str) or not cfg["previous"].startswith("/")
            or not _identifier(BOOT, cfg.get("boot")) or not _number(cfg.get("start")) or cfg["start"] < 0
            or state not in STATES
        ):
            raise RolloutError("unexpected guard status or artifact identity")
        return TrialFiles(cfg, state)

    def _proof_marker(self, fd, sample, phase, stamp, boot):
        cfg = sample.config
        start = cfg["start"]
        if phase == "candidate":
            if cfg["boot"] != boot:
                return False
            metadata = _read(fd, "good", json=True)
        else:
            restore = _read(fd, "restore.json", json=True)
            if restore["boot"] != boot or restore["process"] != stamp:
                return False
            start = restore["start"]
            metadata = _read(fd, "restored-good", json=True)
        if metadata["trial_id"] != cfg["trial_id"] or metadata["boot"] != boot or metadata["process"] != stamp:
            return False
        since, last = metadata["since"], metadata["last"]
        if not all(map(_number, (start, since, last))) or not 0 <= start <= since <= last <= time.monotonic():
            return False
        if phase == "candidate":
            return last - since >= guard.ACCEPT_AFTER
        return last - start < guard.RESTORE_PROOF_WINDOW

    def _verify_terminal(self, fd, trial, target, node, trial_id, sample):
        phase = "candidate" if sample.state == "accepted" else "restored"
        boot = self.boot()
        stamp = self.identity(sample.config, phase)
        if not _identifier(PROCESS, stamp) or not self._proof_marker(fd, sample, phase, stamp, boot):
            return False
        if self.proof(node, phase) is not True:
            return False
        # Keep terminal success bound to the same guard record and currently
        # running immutable identity, including after an operator restart.
        return (
            self._sample(fd, trial, target, node, trial_id) == sample
            and self.identity(sample.config, phase) == stamp and self.boot() == boot
            and self._proof_marker(fd, sample, phase, stamp, boot)
        )

    def observe(self, node: Node, trial_id: str) -> Observation:
        """Read a guard v2 record and drive active heartbeat checks locally."""
        try:
            trial, target = self._trial(node, trial_id)
            fd = _open_private_dir(trial)
            try:
                sample = self._sample(fd, trial, target, node, trial_id)
                state = sample.state
                if state in ("watching", "awaiting-restore-proof"):
                    phase = "candidate" if state == "watching" else "restored"
                    local_trial_proof.heartbeat(
                        trial, lambda: self.proof(node, phase) is True, phase=phase,
                        identity=lambda: self.identity(sample.config, phase),
                    )
                elif state in ("accepted", "reverted") and not self._verify_terminal(
                    fd, trial, target, node, trial_id, sample
                ):
                    state = "unknown"
                # Identity fields come from the matched on-disk status.
                return Observation(sample.config["node_id"], sample.config["trial_id"],
                                   sample.config["candidate_sha256"], state)
            finally:
                os.close(fd)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError, OverflowError):
            return Observation("", "", "", "unknown")
