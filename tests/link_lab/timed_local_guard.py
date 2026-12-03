"""Opt-in real-time (>285s) Garlic rollback fixture; Linux isolated namespace only.

Run with unshare --user --map-root-user --net --pid --fork --mount-proc,
bring its private loopback up, then python3 -B tests/link_lab/timed_local_guard.py.
This uses real Garlic binaries, processes, traffic, timer, and local fleet
adapter, but a test-owned child supervisor instead of the host systemd.
"""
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

fixture=root.parent/"garlic-qa-wsl-024/migration-fixture/diagnose-trusttunnel-tcp-udp.py"

def timed(work, port, echo, core, proc, token, lease, env, request, wait):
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
    manual_abort="--abort" in sys.argv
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
            assert (trial/"event").read_text()=="reverted"
            assert not drop.exists()
            assert calls==["fixture-1"]
            assert len(list(trials.iterdir()))==1
            print(f"PASS: {'manual abort' if manual_abort else 'timer'} {times['rollback_request']-armed:.2f}s; authenticated restored {times['first_restored_traffic']-armed:.2f}s; one real process canary, second node untouched.",flush=True)
    finally:
        if worker:
            worker.join(timeout=3)
        stop_child(current)

# Build an independent, isolated auth fixture from the existing verified loopback setup;
# all services, account records, logs and keys are disposable.
s=fixture.read_text()
a=s.index("        verify_proxy(core,work,port,echo.server_address[1]")
b=s.index("\nwith tempfile.TemporaryDirectory(",a)
s=s[:a]+"        timed(work,port,echo.server_address[1],core,proc,token,lease,env,request,wait)\n"+s[b:s.index('result="PASS:')]
s=s.replace('(base/"trusttunnel-exact-stand.log")','(work/"timed-local-guard.log")')
s=s.replace('        proc=subprocess.Popen([server/"garlic-server",', 
            '        frozen=work/"previous-frozen"\n        shutil.copy2(server/"garlic-server",frozen)\n        frozen.chmod(0o500)\n        proc=subprocess.Popen([frozen,')
exec(compile(s,str(fixture),"exec"),dict(__file__=str(fixture),__name__="__main__",timed=timed))
