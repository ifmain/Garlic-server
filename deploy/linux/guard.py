"""Garlic single-node canary guard (Linux systemd user unit).

285 seconds without a valid proof triggers rollback. This is not a hard
300-second recovery guarantee: systemd and the restored service may be slow.
"reverted" means previous executable identity AND restored traffic verified.
"""
import contextlib
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import tempfile
import time

FAIL_AFTER = 285
ACCEPT_AFTER = 3600
PROOF_GAP = 15
RESTORE_PROOF_WINDOW = 60
TERMINAL = frozenset({"accepted", "reverted", "rollback-unverified", "rollback-failed"})
OVERRIDE_NAME = "zzzzzzzzzz-subscription-trial.conf"

def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()

def system(*args):
    subprocess.run(["systemctl", "--user", *args], check=True, timeout=30)

def main_pid(unit):
    pid = int(subprocess.check_output(
        ["systemctl", "--user", "show", unit, "-p", "MainPID", "--value"], timeout=5))
    if pid <= 1:
        raise RuntimeError("unit does not have a main process")
    return pid

def atomic_write(path, data):
    fd, scratch = tempfile.mkstemp(prefix="." + path.name + "-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(scratch, path)
        dfd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        Path(scratch).unlink(missing_ok=True)

@contextlib.contextmanager
def transition_lock(root):
    fd = os.open(root / "transition.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)

def digest(path):
    with open(path, "rb") as file:
        sha = hashlib.sha256()
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha.update(chunk)
        return sha.hexdigest()

def proc_stamp(pid):
    # The comm field can contain spaces and parentheses; starttime is field 22.
    stat = Path(f"/proc/{pid}/stat").read_text()
    ticks = stat[stat.rindex(")") + 1:].split()[19]
    return f"{pid}:{ticks}"

def process_identity(pid, path, sha256):
    """Match the live inode and its content; guard against stop/restart mid-check."""
    stamp = proc_stamp(pid)
    exe = Path(f"/proc/{pid}/exe")
    if not exe.samefile(path) or digest(exe) != sha256 or not exe.samefile(path) or proc_stamp(pid) != stamp:
        raise RuntimeError("running executable does not match expected immutable artifact")
    return stamp

def running_identity(config, phase):
    kind = "candidate" if phase == "candidate" else "previous"
    return process_identity(main_pid(config["unit"]), config[kind], config[kind + "_sha256"])

def started_identity(config, phase):
    # Type=simple can report a PID before systemd has exec'd the service.
    deadline = time.monotonic() + 3
    while True:
        try:
            return running_identity(config, phase)
        except (FileNotFoundError, ProcessLookupError, RuntimeError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)

def state(root, value):
    atomic_write(root / "event", value)

def read_event(root):
    return (root / "event").read_text()

def marker(root, name, config, start, now):
    """Ignore old-format, out-of-bounds, wrong-trial or non-finite timestamps."""
    try:
        m = json.loads((root / name).read_bytes())
        if m["trial_id"] != config["trial_id"] or m["boot"] != config["boot"]:
            return None
        begin, end = m["since"], m["last"]
        if any(type(x) not in (int, float) or not math.isfinite(x) for x in (begin, end)):
            return None
        if not (start <= begin <= end <= now):
            return None
        if not isinstance(m["process"], str) or not m["process"]:
            return None
        return m
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return None

def candidate_action(root, config, now):
    """Call under transition_lock; process identity is checked before accept."""
    start = config["start"]
    good = marker(root, "good", config, start, now)
    if (root / "abort").exists() or now - (good["last"] if good else start) >= FAIL_AFTER:
        return "restoring"
    if (root / "health-failed").exists():
        return None
    if good and now - good["last"] < PROOF_GAP and good["last"] - good["since"] >= ACCEPT_AFTER:
        try:
            if good["process"] == running_identity(config, "candidate"):
                return "accepted"
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return None
    return None

def revert(root, config, drop):
    # Do not launch an altered baseline. The versioned file must remain
    # available and immutable from arm through revert.
    path = root / "restore.json"
    try:
        if digest(config["previous"]) != config["previous_sha256"]:
            raise RuntimeError("previous executable changed; refusing to restart it")
        drop.unlink(missing_ok=True)
        system("daemon-reload")
        system("restart", config["unit"])
        process = started_identity(config, "restored")
        atomic_write(path, json.dumps({"start":time.monotonic(), "process":process, "boot":boot_id()}))
        with transition_lock(root):
            state(root, "awaiting-restore-proof")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        with transition_lock(root):
            state(root, "rollback-failed")
        raise

def restore_action(root, config, now):
    try:
        restore = json.loads((root / "restore.json").read_bytes())
        if restore["boot"] != boot_id() or now < restore["start"]:
            return "rollback-unverified"
        restored_config = dict(config, boot=restore["boot"])
        m = marker(root, "restored-good", restored_config, restore["start"], now)
        if m and now - m["last"] < PROOF_GAP and m["process"] == restore["process"]:
            if m["process"] == running_identity(config, "restored"):
                return "reverted"
        if now - restore["start"] >= RESTORE_PROOF_WINDOW:
            return "rollback-unverified"
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        return "rollback-unverified"
    return None

def run(root, user):
    config = json.loads((root / "config.json").read_bytes())
    # Old canaries cannot be safely resumed by v2; never replace the running
    # guard script for an existing trial. Its controller must reconcile it.
    if config.get("version") != 2:
        raise RuntimeError("unsupported trial schema; reconcile with original guard")
    drop = user / (config["unit"] + ".d") / OVERRIDE_NAME
    event = read_event(root)
    if event in TERMINAL:
        return
    if event != "awaiting-restore-proof" and (event in ("activating", "restoring") or boot_id() != config["boot"]):
        state(root, "restoring")
        revert(root, config, drop)
    elif event == "armed":
        try:
            if drop.exists() or (root / "abort").exists() or time.monotonic()-config["start"] >= FAIL_AFTER:
                raise RuntimeError("unexpected existing override, abort or expired activation")
            for kind in ("candidate", "previous"):
                if digest(config[kind]) != config[kind+"_sha256"]:
                    raise RuntimeError(f"{kind} artifact changed before activation")
            if running_identity(config, "restored") != config["previous_process"]:
                raise RuntimeError("previous service changed before activation")
            drop.parent.mkdir(exist_ok=True)
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            state(root, "rollback-failed")
            raise
        state(root, "activating")
        try:
            atomic_write(drop, config["override"])
            system("daemon-reload")
            system("restart", config["unit"])
            started_identity(config, "candidate")
            state(root, "watching")
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            state(root, "restoring")
            revert(root, config, drop)
    elif event not in ("watching", "awaiting-restore-proof"):
        raise RuntimeError("unknown trial state; refusing to advance")

    while True:
        action = None
        with transition_lock(root):
            event = read_event(root)
            if event == "watching":
                action = candidate_action(root, config, time.monotonic()) if boot_id() == config["boot"] else "restoring"
            elif event == "awaiting-restore-proof":
                action = restore_action(root, config, time.monotonic())
            elif event in TERMINAL:
                return
            else:
                raise RuntimeError("unknown trial transition")
            if action:
                state(root, action)
        if action in TERMINAL:
            return
        if action == "restoring":
            revert(root, config, drop)
        time.sleep(0.5)

if __name__ == "__main__":
    run(Path(__file__).resolve().parent, Path.home() / ".config/systemd/user")
