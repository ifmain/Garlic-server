"""Run in the existing isolated Garlic WSL loopback stand."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
bridge_file = root / "deploy/linux/local_trial_proof.py"
fixture = root.parent / "garlic-qa-wsl-024/migration-fixture/diagnose-trusttunnel-tcp-udp.py"
sys.path.insert(0, str(bridge_file.parent))
spec = importlib.util.spec_from_file_location("bridge", bridge_file)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


def listener_proof(trial, core, port, echo, credentials):
    return bridge.authenticated_echo(core, trial / "ca.pem", f"https://127.0.0.1:{port}", echo, credentials)


def live(work, port, echo, core, proc, token, lease):
    config = dict(version=2, trial_id="fixture-rollout", boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(), start=time.monotonic())
    (work / "config.json").write_text(json.dumps(config))
    (work / "event").write_text("watching")
    binary = Path.home() / ".local/garlic-build/server-exact-target/debug/garlic-server"
    digest = bridge.guard.digest(binary)
    identity = lambda: bridge.guard.process_identity(proc.pid, binary, digest) if proc.poll() is None else None
    creds = dict(username=lease, password=token)
    with patch.dict(os.environ, {"HOME": str(work)}):
        with bridge.local_serial():
            other = subprocess.run(
                [sys.executable, "-c", """
import runpy,sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).parent))
runpy.run_path(sys.argv[1])['local_serial']().__enter__()
""", str(bridge_file)],
                capture_output=True, timeout=5,
            )
            assert other.returncode and b"another rollout controller holds the local lock" in other.stderr
            assert not bridge.heartbeat(work, lambda: True, identity=lambda: False)
            assert not bridge.heartbeat(work, lambda: listener_proof(work, core, port, echo, dict(username=lease, password="invalid-fixture-secret")), identity=identity)
            assert not (work / "good").exists()
            assert bridge.heartbeat(work, lambda: listener_proof(work, core, port, echo, creds), identity=identity)
            old_good=(work / "good").read_bytes()
            assert not bridge.heartbeat(work, lambda: False, identity=identity)
            assert (work / "good").read_bytes() == old_good
            (work / "abort").touch()
            assert not bridge.heartbeat(work, lambda: listener_proof(work, core, port, echo, creds), identity=identity)
            assert (work / "good").read_bytes() == old_good
            (work / "abort").unlink()
            (work / "restore.json").write_text(json.dumps(dict(start=time.monotonic(), process=identity(), boot=config["boot"])))
            (work / "event").write_text("awaiting-restore-proof")
            assert bridge.heartbeat(work, lambda: listener_proof(work, core, port, echo, creds), identity=identity, phase="restored")
            assert (work / "restored-good").exists()
            (work / "event").write_text("watching")
            # Deliberately put the synthetic trial at the hard rollback boundary.
            config["start"] = time.monotonic() - 285
            (work / "config.json").write_text(json.dumps(config))
            (work / "good").unlink()
            assert not bridge.heartbeat(work, lambda: listener_proof(work, core, port, echo, creds), identity=identity)
            assert not (work / "good").exists()
    print("PASS: live authenticated data marks healthy; wrong credentials, wrong process, failed probe, abort or expiry never mark. A second local process could not acquire the controller lock.")


def revoked(work, port, echo, core, token, lease):
    assert not listener_proof(work, core, port, echo, dict(username=lease, password=token))
    print("PASS: revoking the fixture lease made the real functional probe fail; no external traffic.")


s = fixture.read_text()
a = s.index("        verify_proxy(core,work,port,echo.server_address[1]")
b = s.index('        request("/v1/auth/device/release"', a)
s = s[:a] + "        live(work,port,echo.server_address[1],core,proc,token,lease)\n" + s[b:]
a = s.index('        assert check()!=0, "released lease remained valid"')
s = s[:a]+"        revoked(work,port,echo.server_address[1],core,token,lease)\n"+s[a:]
s = s.replace("trusttunnel-exact-stand.log", "canary-authenticated-proof-stand.log")
s = s[:s.index('result="PASS:')]
exec(compile(s,str(fixture),"exec"), dict(__file__=str(fixture),__name__="__main__",live=live,revoked=revoked))
