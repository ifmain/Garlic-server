"""Opt-in real-time (>285s) Garlic rollback fixture; Linux isolated namespace only.

Run with unshare --user --map-root-user --net --pid --fork --mount-proc,
bring its private loopback up, then run this script with --server-bins and --client.
This uses real Garlic binaries, processes, traffic, timer, and local fleet
adapter, but a test-owned child supervisor instead of the host systemd.
"""
import argparse
import contextlib
import secrets
import socket
import socketserver
import tempfile
import uuid
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

root=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(root/"deploy/linux"))
import arm
import fleet_rollout as fleet
import guard
import local_fleet_guard as adapter
import local_trial_proof as proof

from run import Echo, free_port, start_exit, wait

def timed(work, port, echo, core, proc, token, lease, env, request, manual_abort):
    # This accepted prerequisite avoids looping over processes from a real host.
    if os.getpid() != 1 or len(Path("/proc/net/route").read_text().splitlines()) != 1:
        raise RuntimeError("run in a dedicated PID + network namespace with no non-loopback routes")
    trials=work/"trials"
    trials.mkdir(mode=0o700)
    user=work/"user-units"
    user.mkdir(mode=0o700)
    drop=user/"fixture-1.service.d"/guard.OVERRIDE_NAME
    previous=Path(os.readlink(f"/proc/{proc.pid}/exe")).resolve(strict=True)
    artifact=work/"test-candidate"
    shutil.copyfile(previous,artifact)
    sha=guard.digest(artifact)
    endpoint=f"https://127.0.0.1:{port}"
    old_credentials=dict(username=lease,password=token)
    def nonce(credentials):
        return proof.authenticated_echo(core,work/"ca.pem",endpoint,echo,credentials)
    assert nonce(old_credentials),"pretrial previous process did not pass authenticated traffic"
    current=proc
    trial=None
    worker=None
    errors=[]
    times={}
    calls=[]
    def stop_child(child):
        if child.poll() is None:
            # kill is confined to the exact child owned by the fixture; a
            # SIGSTOPed process cannot finish cleanly after SIGTERM alone.
            child.kill()
            child.wait(timeout=5)
    def main_pid(unit):
        assert unit=="fixture-1.service"
        if current.poll() is not None:
            raise RuntimeError("fixture process exited")
        return current.pid
    def guard_worker():
        try:
            guard.run(trial,user)
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
    def system(*args):
        nonlocal worker,current
        if args[0]=="enable":
            worker=threading.Thread(target=guard_worker,daemon=True)
            worker.start()
            return
        if args==("daemon-reload",):
            return
        if args!=("restart","fixture-1.service"):
            raise AssertionError("unexpected simulated systemd operation")
        replacing=drop.exists()
        if not replacing:
            times["rollback_request"]=time.monotonic()
            print(f"Rollback requested at {times['rollback_request']-started:.2f} s",flush=True)
        binary=trial/"candidate" if replacing else previous
        old=current
        stop_child(old)
        log=work/("candidate-proc.log" if replacing else "baseline-proc.log")
        with log.open("w") as stream:
            current=subprocess.Popen([binary,"--role","exit"],env=env,cwd=work,stdout=stream,stderr=stream)
        try:
            wait(lambda:request("/v1/auth/info"))
        except RuntimeError as exc:
            safe_lines = [line for line in log.read_text().splitlines()
                          if any(level in line.lower() for level in ("error","already in use"))]
            raise RuntimeError(f"fixture readiness failed; child rc={current.poll()}; {safe_lines[-2:]}") from exc
        if replacing:
            current.send_signal(signal.SIGSTOP)
            print("Isolated candidate suspended; authenticated heartbeat must fail.",flush=True)
    def launch(folder,args):
        nonlocal trial
        trial=folder
        _,candidate,role,_,trial_id,_,node_id,_,checksum=args
        if node_id!="fixture-1":
            raise AssertionError("fleet armed a second node after rollback")
        calls.append(node_id)
        arm.arm(folder,user,SimpleNamespace(unit="fixture-1.service",candidate=candidate,
                role=role,trial_id=trial_id,node_id=node_id,candidate_sha256=checksum))
    def check(node,phase):
        if phase=="candidate":
            ok=nonce(old_credentials)
            if manual_abort and not ok:
                (trial/"abort").touch()
            return ok
        # Issue a fresh authorized lease in case the ordinary short device
        # lease expired during the full real-time guard wait.
        try:
            device=request("/v1/auth/device/claim",{"device_id":"ca1d1b76-f5de-478b-b381-56460e13d4dc","takeover":True},token)["token"]
            ok=nonce(dict(username=device,password=token))
        except OSError:
            return False
        if ok and "first_restored_traffic" not in times:
            times["first_restored_traffic"]=time.monotonic()
            print(f"Authenticated traffic restored at {times['first_restored_traffic']-started:.2f} s",flush=True)
        return ok
    manifest=work/"manifest.json"
    manifest.write_text(json.dumps(dict(version=1,release_id="rollback-lab",nodes=[
        dict(id=name,role="exit",artifact=artifact.name,sha256=sha)
        for name in ("fixture-1","fixture-2")])))
    plan=fleet.Plan.load(manifest)
    a=adapter.LocalGuardAdapter(trials, {
            "fixture-1":adapter.LocalTarget("fixture-1.service","exit"),
            "fixture-2":adapter.LocalTarget("fixture-2.service","exit")},check,launch=launch)
    started=time.monotonic()
    try:
        # Patch only locally managed service operations, never clocks, probes,
        # artifact identity, controller state, or user network config.
        with patch.object(guard,"system",system),patch.object(guard,"main_pid",main_pid):
            try:
                fleet.run(plan,a,work/"controller",timeout=410,interval=2)
            except fleet.RolloutError as exc:
                assert str(exc)=="release stopped at fixture-1: reverted",(str(exc),errors)
            else:
                raise AssertionError("fleet should stop after rollback")
            assert not errors,errors
            armed=json.loads((trial/"config.json").read_text())["start"]
            if not manual_abort:
                assert times["rollback_request"]-armed>=guard.FAIL_AFTER, times
            restored_after = times["first_restored_traffic"] - armed
            assert 0 <= restored_after <= 300, f"authenticated recovery took {restored_after:.2f}s"
            assert (trial/"event").read_text()=="reverted"
            assert not drop.exists()
            assert calls==["fixture-1"]
            assert len(list(trials.iterdir()))==1
            print(f"PASS: {'manual abort' if manual_abort else 'timer'} {times['rollback_request']-armed:.2f}s; authenticated restored {times['first_restored_traffic']-armed:.2f}s; one real process canary, second node untouched.",flush=True)
    finally:
        if worker:
            worker.join(timeout=3)
        stop_child(current)


def run_trial(folder, bins, core, manual_abort):
    if os.getpid() != 1 or len(Path("/proc/net/route").read_text().splitlines()) != 1:
        raise RuntimeError("run in a dedicated PID and loopback network namespace")
    with contextlib.ExitStack() as stack:
        echo = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo))
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        stack.callback(echo.shutdown)
        echo_port = echo.server_address[1]
        work = folder / "first"
        baseline = {}
        def launch(args, **kwargs):
            frozen = work / "previous-frozen"
            shutil.copy2(args[0], frozen)
            frozen.chmod(0o500)
            process = subprocess.Popen([frozen, *args[1:]], **kwargs)
            baseline.update(proc=process, env=kwargs["env"])
            return process
        port, token, request = start_exit(work, bins, stack, start_server=launch)
        claim = {"device_id": str(uuid.uuid4())}
        lease = request("/v1/auth/device/claim", claim, token)["token"]
        second = folder / "second"
        spare, spare_token, spare_request = start_exit(second, bins, stack)
        spare_lease = spare_request("/v1/auth/device/claim", claim, spare_token)["token"]
        proxy_port = free_port()
        proxy = subprocess.Popen([core, "trusttunnel", "proxy", f"https://127.0.0.1:{spare}",
                                  "--bind", f"127.0.0.1:{proxy_port}", "--credentials-stdin"],
                                 env=dict(os.environ, GARLIC_TRUSTTUNNEL_CA_CERT=str(second/"ca.pem")),
                                 cwd=second, stdin=subprocess.PIPE, text=True)
        stack.callback(proxy.wait, 10)
        stack.callback(proxy.terminate)
        proxy.stdin.write(json.dumps({"username":spare_lease, "password":spare_token}))
        proxy.stdin.close()
        sock = None
        def connect():
            nonlocal sock
            sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=3)
            return True
        wait(connect)
        stack.enter_context(sock)
        stream = stack.enter_context(sock.makefile("rb"))
        address = f"127.0.0.1:{echo_port}"
        sock.sendall(f"CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n".encode())
        assert stream.readline(2048).startswith(b"HTTP/1.1 200")
        while True:
            line = stream.readline(2048)
            if line == b"\r\n":
                break
            if not line:
                raise RuntimeError("reserve connection closed during setup")
        def heartbeat():
            data = secrets.token_bytes(64)
            sock.sendall(data)
            if stream.read(len(data)) != data:
                raise RuntimeError("reserve connection lost data")
        heartbeat()
        stop = threading.Event()
        errors = []
        successes = []
        monitor_start = time.monotonic()
        def monitor():
            try:
                last_renew = monitor_start
                while not stop.wait(1):
                    if time.monotonic() - last_renew >= 10:
                        spare_request("/v1/auth/device/renew", {"token": spare_lease}, spare_token)
                        last_renew = time.monotonic()
                    heartbeat()
                    successes.append(time.monotonic())
            except Exception as exc:
                errors.append(f"{time.monotonic() - monitor_start:.2f}s: {exc}")
        monitor_thread = threading.Thread(target=monitor)
        monitor_thread.start()
        try:
            timed(work, port, echo_port, core, baseline["proc"], token, lease,
                  baseline["env"], request, manual_abort)
        finally:
            stop.set()
            monitor_thread.join()
        assert not errors, errors
        heartbeat()
        print(f"PASS: same TCP connection through second exit survived; {len(successes)} periodic echoes.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-bins", type=Path, required=True)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--abort", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="garlic-rollback-") as temp:
        run_trial(Path(temp), args.server_bins.resolve(strict=True),
                  args.client.resolve(strict=True), args.abort)
