"""Local-only heartbeat proof for an isolated TrustTunnel exit canary.

This is not a fleet launcher. Run all local trial controllers under one
controlling Unix account. Hold the lock from before arming until the trial
is accepted or reverted; do not invoke arm.py outside that lock.
"""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
import guard


@contextlib.contextmanager
def local_serial():
    lock = Path.home() / ".local/state/garlic-rollout/controller.lock"
    lock.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("another rollout controller holds the local lock") from None
        yield
    finally:
        os.close(fd)


def _receive(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise OSError("echo closed early")
        data.extend(chunk)
    return bytes(data)


def authenticated_echo(core, ca, endpoint, echo_port, credentials):
    """Test TLS verification, legitimate client authorization, and data."""
    url = urlsplit(endpoint)
    if (url.scheme, url.hostname, url.username, url.password) != ("https", "127.0.0.1", None, None):
        raise ValueError("the candidate must be an IPv4 loopback HTTPS fixture")
    if not url.port or url.path not in ("", "/") or url.query or url.fragment:
        raise ValueError("the candidate must be an HTTPS origin")
    if not 0 < echo_port < 65536 or echo_port == url.port:
        raise ValueError("invalid loopback echo port")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GARLIC_")}
    env["GARLIC_TRUSTTUNNEL_CA_CERT"] = str(Path(ca).resolve(strict=True))
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    core = str(Path(core).resolve(strict=True))
    args = [core, "trusttunnel", "proxy", endpoint, "--bind", f"127.0.0.1:{port}", "--credentials-stdin"]
    with tempfile.TemporaryDirectory(prefix="garlic-canary-proxy-") as work:
        env.update(HOME=work, XDG_CONFIG_HOME=work, XDG_DATA_HOME=work)
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, env=env, cwd=work) as proxy:
            try:
                proxy.stdin.write(json.dumps(credentials).encode("utf-8"))
                proxy.stdin.close()
                deadline = time.monotonic() + 2
                while proxy.poll() is None and time.monotonic() < deadline:
                    try:
                        stream = socket.create_connection(("127.0.0.1", port), timeout=.2)
                        break
                    except OSError:
                        time.sleep(.05)
                else:
                    return False
                with stream:
                    stream.settimeout(2)
                    target = f"127.0.0.1:{echo_port}"
                    stream.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
                    head = bytearray()
                    while not head.endswith(b"\r\n\r\n"):
                        if len(head) >= 4096 or time.monotonic() >= deadline + 2:
                            return False
                        head.extend(_receive(stream, 1))
                    if not head.startswith(b"HTTP/1.1 200 "):
                        return False
                    nonce = secrets.token_bytes(64)
                    stream.sendall(nonce)
                    return secrets.compare_digest(_receive(stream, len(nonce)), nonce)
            except OSError:
                return False
            finally:
                if proxy.poll() is None:
                    proxy.terminate()
                    try:
                        proxy.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proxy.kill()
                        proxy.wait(timeout=2)


def _phase_state(trial, config_bytes, phase, now):
    if (trial / "config.json").read_bytes() != config_bytes:
        return None
    cfg = json.loads(config_bytes)
    if cfg["version"] != 2:
        return None
    if phase == "candidate":
        if (trial / "event").read_text() != "watching" or (trial / "abort").exists():
            return None
        if cfg["boot"] != guard.boot_id():
            return None
        start = cfg["start"]
        good = guard.marker(trial, "good", cfg, start, now)
        if not (0 <= now - (good["last"] if good else start) < guard.FAIL_AFTER):
            return None
        return cfg, start, good, None
    if phase == "restored":
        if (trial / "event").read_text() != "awaiting-restore-proof":
            return None
        restored = json.loads((trial / "restore.json").read_bytes())
        if restored["boot"] != guard.boot_id() or not (0 <= now - restored["start"] < guard.RESTORE_PROOF_WINDOW):
            return None
        return dict(cfg, boot=restored["boot"]), restored["start"], None, restored["process"]
    raise ValueError("unknown health proof phase")


def heartbeat(trial, proof, *, phase="candidate", identity=None):
    """Publish proof of real traffic tied to a live, SHA-256-bound process.

    Caller must hold local_serial throughout the single-unit trial. For a test
    adapter without systemd, identity may return the same stamp format as
    guard.running_identity, never just a boolean. In production the default
    always verifies MainPID, its inode, starttime, and executable digest.
    """
    trial = Path(trial).resolve(strict=True)
    name = "good" if phase == "candidate" else "restored-good"
    failed = trial / "health-failed"
    try:
        cfg_bytes = (trial / "config.json").read_bytes()
        def checked():
            result = _phase_state(trial, cfg_bytes, phase, time.monotonic())
            if not result:
                return None
            cfg, start, good, restored_process = result
            process = identity() if identity else guard.running_identity(cfg, phase)
            if not isinstance(process, str) or not process or (restored_process and restored_process != process):
                return None
            return cfg, start, good, process
        first = checked()
        if not first:
            return False
        # A failed check is different from the absence of a check. It resets
        # continuous acceptance without postponing the 285-second fail timer.
        try:
            ok = bool(proof())
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            ok = False
        with guard.transition_lock(trial):
            last = checked()
            if not last or first[3] != last[3]:
                return False
            cfg, _, prior, process = last
            now = time.monotonic()
            # Identity verification can take long; recheck clocks immediately
            # before using this evidence so that a timed-out trial cannot revive.
            if not _phase_state(trial, cfg_bytes, phase, now):
                return False
            if not ok:
                if phase == "candidate":
                    guard.atomic_write(failed, str(now))
                return False
            since = now
            if prior and not failed.exists() and prior["process"] == process and now - prior["last"] < guard.PROOF_GAP:
                since = prior["since"]
            guard.atomic_write(trial / name, json.dumps(
                dict(trial_id=cfg["trial_id"], boot=cfg["boot"], process=process, since=since, last=now)))
            if phase == "candidate":
                failed.unlink(missing_ok=True)
        return True
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        return False
