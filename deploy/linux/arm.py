"""Arm one Linux service using distinct, immutable, SHA-256-bound artifacts."""
import argparse
import json
import os
from pathlib import Path
import re
import time
import uuid
import guard

IDENTIFIER = re.compile(r"[A-Za-z0-9._-]{1,128}")
UNIT = re.compile(r"[-A-Za-z0-9._@]+\.service")
SAFE_PATH = re.compile(r"/[-A-Za-z0-9._/]+")
SHA256 = re.compile(r"[0-9a-f]{64}")

def systemd_path(path):
    # These inputs are inserted into ExecStart unquoted; reject substitutions,
    # whitespace, controls, and metacharacters instead of allocating them.
    value = str(path)
    if not SAFE_PATH.fullmatch(value):
        raise ValueError(f"path not representable safely in unit: {value!r}")
    return value

def arm(root, user, args):
    unit, role = args.unit, args.role
    if not UNIT.fullmatch(unit):
        raise ValueError("expected an explicit systemd service unit")
    trial_id = args.trial_id or (uuid.uuid4().hex if role == "drill" else "")
    node_id = args.node_id or ("isolated-drill" if role == "drill" else "")
    if not all(IDENTIFIER.fullmatch(x) for x in (trial_id, node_id)):
        raise ValueError("supply valid --trial-id and --node-id")
    candidate = Path(args.candidate).resolve(strict=True)
    if not candidate.is_file() or not os.access(candidate, os.X_OK):
        raise ValueError("candidate is not an executable file")
    expected = args.candidate_sha256 or (guard.digest(candidate) if role == "drill" else "")
    if not SHA256.fullmatch(expected) or guard.digest(candidate) != expected:
        raise ValueError("candidate digest does not match --candidate-sha256")
    candidate_name = systemd_path(candidate)
    guard_name = systemd_path(root / "guard.py")
    drop = user / (unit + ".d") / guard.OVERRIDE_NAME
    watch = "garlic-" + root.name + "-guard.service"
    if not UNIT.fullmatch(watch) or (user / watch).exists():
        raise ValueError("invalid or existing canary guardian unit")
    with guard.transition_lock(root):
        if any((root / f).exists() for f in ("config.json", "event", "good", "restored-good", "restore.json", "abort", "health-failed")):
            raise RuntimeError("prior trial state present; use a fresh trial directory")
        if drop.exists():
            raise RuntimeError("prior trial override present")
        if role == "drill":
            if (user / unit).exists():
                raise ValueError("the isolated drill unit already exists")
            guard.atomic_write(user / unit, "[Service]\nExecStart=/usr/bin/sleep infinity\n")
            guard.system("daemon-reload")
            guard.system("start", unit)
        pid = guard.main_pid(unit)
        proc = Path(f"/proc/{pid}")
        argv = (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
        if role != "drill" and argv[1:] != [b"--role", role.encode()]:
            raise RuntimeError("unexpected service arguments")
        previous = (proc / "exe").resolve(strict=True)
        if previous.samefile(candidate):
            raise ValueError("candidate and baseline must be distinct files")
        previous_digest = guard.digest(previous)
        pin = getattr(args, "previous_sha256", None)
        if pin is not None and (not SHA256.fullmatch(pin) or previous_digest != pin):
            raise ValueError("running previous artifact does not match --previous-sha256")
        previous_process = guard.process_identity(pid, previous, previous_digest)
        override = "[Service]\nExecStart=\nExecStart="+candidate_name+" "+("7200" if role=="drill" else "--role "+role)+"\n"
        if role == "coordinator" and not any(
                x.startswith(b"GARLIC_ACCOUNT_AUTHORITY=") and x.split(b"=", 1)[1]
                for x in (proc / "environ").read_bytes().split(b"\0")):
            db = Path.home() / "garlic/registry/subscriptions.sqlite"
            if not db.is_file():
                raise RuntimeError("missing registry")
            override += "Environment=GARLIC_SUBSCRIPTION_DB=" + systemd_path(db) + "\n"
        cfg = dict(version=2, trial_id=trial_id, node_id=node_id, unit=unit,
                   candidate=str(candidate), candidate_sha256=expected,
                   previous=str(previous), previous_sha256=previous_digest,
                   previous_process=previous_process, override=override,
                   boot=guard.boot_id(), start=time.monotonic())
        guard.atomic_write(root / "config.json", json.dumps(cfg))
        guard.state(root, "armed")
        guard.atomic_write(user / watch,
            "[Unit]\nDescription=Garlic release rollback\n[Service]\n"
            "ExecStart=/usr/bin/python3 " + guard_name + "\n"
            "Restart=on-failure\nRestartSec=1\n[Install]\nWantedBy=default.target\n")
    guard.system("daemon-reload")
    guard.system("enable", "--now", watch)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unit")
    parser.add_argument("candidate")
    parser.add_argument("role", choices=("entry","exit","coordinator","drill"))
    parser.add_argument("--trial-id")
    parser.add_argument("--node-id")
    parser.add_argument("--candidate-sha256")
    parser.add_argument("--previous-sha256", help="require the running baseline to match this SHA-256")
    arm(Path(__file__).resolve().parent, Path.home()/".config/systemd/user", parser.parse_args())
