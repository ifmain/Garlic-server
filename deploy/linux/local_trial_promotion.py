"""Locally promote a verified Garlic guard-v2 canary without restarting it.

Call promotion under the designated fleet controller lock. Both old and new
artifacts and the verified trial record are retained. The permanent managed
drop-in is installed durably before the matching transient one is removed, so a
controller crash between those operations never leaves a missing start command.
No remote transport or arbitrary command execution is provided here.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

import guard
from fleet_rollout import RolloutError, _canonical
from local_fleet_guard import LocalGuardAdapter, _open_private_dir, _read


PERMANENT = "zzzzzzzzzy-garlic-release.conf"
JOURNAL = "promotion.json"
SAFE_PATH = re.compile(r"/[-A-Za-z0-9._/]+")
SAFE_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]*\.service")


class SystemdUser:
    """Fixed local systemd operations; no service start/restart is used."""

    @staticmethod
    def _value(unit, prop):
        return subprocess.check_output(
            ["systemctl", "--user", "show", f"--property={prop}", "--value", "--", unit],
            text=True, timeout=5,
        ).strip()

    def dropins(self, unit):
        value = self._value(unit, "DropInPaths")
        paths = value.split()
        if any(not SAFE_PATH.fullmatch(path) for path in paths):
            raise RolloutError("cannot determine unambiguous loaded drop-in order")
        return tuple(Path(path) for path in paths)

    def effective(self, unit, candidate, role):
        value = self._value(unit, "ExecStart")
        args = f"{candidate} --role {role}"
        # systemd's machine-readable-ish show property represents the command
        # as one { ... } entry. Do not accept prefix/substring matches.
        path = re.escape(str(candidate))
        argv = re.escape(args)
        return re.fullmatch(r"\{\s*path=" + path + r"\s*;\s*argv\[\]=" + argv
                            + r"\s*;[^{}]*\}", value) is not None

    @staticmethod
    def reload():
        guard.system("daemon-reload")


@dataclass(frozen=True)
class Promotion:
    trial: Path
    adopted: bool


def _optional(fd, name):
    try:
        return _read(fd, name)
    except FileNotFoundError:
        return None


def _sync(fd):
    os.fsync(fd)


def _remove(path, dir_fd):
    path.unlink(missing_ok=True)
    _sync(dir_fd)


def _unit_directory(path):
    fd = _open_private_dir(path, validate=False)
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        os.close(fd)
        raise RolloutError("user service directory must be operator-owned and not publicly writable")
    return fd


def _normalize_override(cfg, role):
    candidate, previous = cfg["candidate"], cfg["previous"]
    if not SAFE_PATH.fullmatch(candidate) or not SAFE_PATH.fullmatch(previous):
        raise RolloutError("unexpected path syntax in v2 trial")
    prefix = f"[Service]\nExecStart=\nExecStart={candidate} --role {role}\n"
    configured = cfg.get("override")
    if not isinstance(configured, str) or not configured.startswith(prefix):
        raise RolloutError("trial does not contain the accepted role start command")
    suffix = configured[len(prefix):]
    if suffix and (role != "coordinator" or not suffix.endswith("\n") or
                   not suffix.startswith("Environment=GARLIC_SUBSCRIPTION_DB=") or
                   not SAFE_PATH.fullmatch(suffix[len("Environment=GARLIC_SUBSCRIPTION_DB="):-1])):
        raise RolloutError("trial contains unmanaged overrides")
    return configured


def _matches_baseline(text, cfg, role):
    if text is None:
        return True
    copy = dict(cfg, candidate=cfg["previous"], override=text)
    try:
        _normalize_override(copy, role)
    except (RolloutError, ValueError, TypeError):
        return False
    return True


def _check_order(paths, transient, permanent, pending, unit):
    for path in paths:
        if path in (transient, permanent):
            continue
        if not path.is_absolute() or path.name >= permanent.name:
            raise RolloutError(f"unmanaged drop-in may override promotion for {unit}")
    if not pending and transient not in paths:
        raise RolloutError("guard's accepted override is not loaded by systemd")


def _status_record(fd, desired):
    try:
        record = _read(fd, JOURNAL, json=True)
    except FileNotFoundError:
        return None
    if not isinstance(record, dict) or set(record) != set(desired) | {"before", "state"} or \
            any(type(record[k]) is not type(v) or record[k] != v for k,v in desired.items()) or \
            record["state"] not in ("prepared", "promoted") or \
            record["before"] is not None and not isinstance(record["before"], str):
        raise RolloutError("promotion journal has an unrelated identity")
    return record


def _save(path, record):
    guard.atomic_write(path, _canonical(record).decode("ascii") + "\n")


def promote(adapter: LocalGuardAdapter, node, trial_id, user_units: Path, *,
            backend=None) -> Promotion:
    """Adopt only this exact healthy accepted trial, with crash-safe retry.

    user_units is the private operator-owned systemd user unit directory used
    by arm.py. Live callers use the fixed SystemdUser actions; synthetic tests
    can pass an isolated temporary backend, never used for configured units.
    """
    if backend is None:
        expected = Path.home() / ".config/systemd/user"
        if user_units != expected:
            raise RolloutError("default launcher requires the current operator's systemd unit directory")
        backend = SystemdUser()
    trial, target = adapter._trial(node, trial_id)
    unit = target.unit
    if not SAFE_UNIT.fullmatch(unit) or not user_units.is_absolute() or user_units.is_symlink():
        raise RolloutError("invalid provisioned service target")
    drop_dir = user_units / (unit + ".d")
    transient = drop_dir / guard.OVERRIDE_NAME
    permanent = drop_dir / PERMANENT
    if permanent.name >= transient.name:
        raise RolloutError("permanent drop-in must lose priority to an active canary")

    # Read a bound exact v2 record from the real guard directory, never
    # fabricate a response from the manifest/request.
    fd = _open_private_dir(trial)
    try:
        with guard.transition_lock(trial):
            sample = adapter._sample(fd, trial, target, node, trial_id)
            cfg = sample.config
            if sample.state != "accepted":
                raise RolloutError("trial has not been accepted")
            wanted = _normalize_override(cfg, target.role)
            desired = {
                "version": 1, "unit": unit, "node_id": node.id, "trial_id": trial_id,
                "candidate_sha256": node.candidate.sha256, "candidate": cfg["candidate"],
                "previous": cfg["previous"], "previous_sha256": cfg["previous_sha256"],
                "override": wanted,
            }
            record = _status_record(fd, desired)
            if record and record["state"] == "promoted":
                return Promotion(trial, False)
            if adapter.observe(node, trial_id).state != "accepted":
                raise RolloutError("cannot re-verify accepted process and traffic")

            # The root and final drop-in dir must not be links or writable by
            # other users. Names are fixed and supplied by the existing unit.
            units_fd = _unit_directory(user_units)
            try:
                drop_fd = _unit_directory(drop_dir)
                try:
                    current = _optional(drop_fd, transient.name)
                    managed = _optional(drop_fd, permanent.name)
                    if current not in (None, wanted):
                        raise RolloutError("transient override does not match the accepted guard trial")
                    _check_order(backend.dropins(unit), transient, permanent, bool(record), unit)
                    if record is None:
                        if current != wanted or not _matches_baseline(managed, cfg, target.role):
                            raise RolloutError("managed baseline or transient override is inconsistent")
                        record = dict(desired, before=managed, state="prepared")
                        _save(trial / JOURNAL, record)
                    elif not _matches_baseline(record["before"], cfg, target.role) or \
                            managed not in (record["before"], wanted) or \
                            current is None and managed != wanted:
                        raise RolloutError("prepared promotion no longer matches local unit files")

                    try:
                        if managed != wanted:
                            guard.atomic_write(permanent, wanted)
                        if current is not None:
                            _remove(transient, drop_fd)
                        backend.reload()
                        loaded = backend.dropins(unit)
                        _check_order(loaded, transient, permanent, True, unit)
                        if transient in loaded or permanent not in loaded or \
                                not backend.effective(unit, Path(cfg["candidate"]), target.role) or \
                                adapter.observe(node, trial_id).state != "accepted":
                            raise RolloutError("promoted start command or functional proof did not verify")
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                        # Keep the accepted transient override in front if
                        # reload or verification is uncertain. No restart.
                        try:
                            if _optional(drop_fd, transient.name) not in (None, wanted) or \
                                    _optional(drop_fd, permanent.name) not in (record["before"], wanted):
                                raise RolloutError("unit files changed outside this promotion")
                            guard.atomic_write(transient, wanted)
                            if record["before"] is None:
                                _remove(permanent, drop_fd)
                            else:
                                guard.atomic_write(permanent, record["before"])
                            backend.reload()
                        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as recovery:
                            raise RolloutError("promotion failed; transient override recovery unverified") from recovery
                        raise RolloutError("promotion failed; accepted transient override restored") from error

                    record["state"] = "promoted"
                    _save(trial / JOURNAL, record)
                    return Promotion(trial, True)
                finally:
                    os.close(drop_fd)
            finally:
                os.close(units_fd)
    finally:
        os.close(fd)


class PromotingAdapter:
    """Optional composition: do not report accepted to fleet until promoted."""

    def __init__(self, adapter, user_units, *, backend=None):
        self.adapter = adapter
        self.user_units = user_units
        self.backend = backend

    def arm(self, node, trial_id, candidate):
        self.adapter.arm(node, trial_id, candidate)

    def observe(self, node, trial_id):
        observation = self.adapter.observe(node, trial_id)
        if observation.state == "accepted":
            promote(self.adapter, node, trial_id, self.user_units, backend=self.backend)
        return observation
