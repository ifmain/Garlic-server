"""Exercise unversioned adoption and real systemd rollback on a private loopback unit."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from run import Echo, start_exit, wait
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"deploy/linux"))
import guard
from legacy_baseline import adopt, PERMANENT
from local_trial_proof import authenticated_echo, heartbeat as mark

def exercise(work, stack, bins):
    runtime=Path(os.environ["XDG_RUNTIME_DIR"])/"systemd/user"
    runtime.mkdir(mode=0o700,parents=True,exist_ok=True)
    name="garlic-qa-"+uuid.uuid4().hex+".service"
    unit=runtime/name
    folder=runtime/(name+".d")
    folder.mkdir(mode=0o700)
    folder.chmod(0o775)
    legacy=work/"legacy";legacy.mkdir(mode=0o700)
    baseline=bins/"garlic-server"
    candidate=work/"candidate"
    shutil.copy2(baseline,candidate)
    wanted=f"[Service]\nExecStart=\nExecStart={baseline} --role exit\n"
    old=folder/guard.OVERRIDE_NAME
    def clean():
        guard.system("stop",name)
        unit.unlink(missing_ok=True)
        for f in (old,folder/PERMANENT):f.unlink(missing_ok=True)
        folder.rmdir()
        guard.system("daemon-reload")
    stack.callback(clean)
    class Managed:
        def terminate(self):pass
        def wait(self,timeout):pass
    def launch(args,env,cwd):
        config=work/"exit.env"
        config.write_text("".join(f"{k}={v}\n" for k,v in env.items() if k.startswith("GARLIC_")))
        guard.atomic_write(unit,f"[Service]\nEnvironmentFile={config}\nExecStart=/usr/bin/false\n")
        guard.atomic_write(old,wanted)
        guard.system("daemon-reload");guard.system("start",name)
        return Managed()
    auth=work/"auth"
    port,token,api=start_exit(auth,bins,stack,start_server=launch)
    (legacy/"config.json").write_text(json.dumps(dict(unit=name,previous="/usr/bin/false",override=wanted,boot=guard.boot_id(),start=time.monotonic())))
    guard.state(legacy,"accepted")
    echo=stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0),Echo))
    threading.Thread(target=echo.serve_forever,daemon=True).start()
    stack.callback(echo.shutdown)
    device=str(uuid.uuid4())
    def proof():
        lease=api("/v1/auth/device/claim",{"device_id":device},token)["token"]
        try:
            return authenticated_echo(Path(sys.argv[2]).resolve(strict=True),auth/"ca.pem",f"https://127.0.0.1:{port}",
                                      echo.server_address[1],dict(username=lease,password=token))
        finally:
            api("/v1/auth/device/release",{"token":lease},token)
    conn=http.client.HTTPSConnection("127.0.0.1",port,timeout=5,context=ssl.create_default_context(cafile=auth/"ca.pem"))
    stack.callback(conn.close)
    def heartbeat():
        conn.request("GET","/v1/auth/me",headers={"Authorization":"Bearer "+token})
        response=conn.getresponse();assert response.status==200 and json.load(response)["principal"]
    heartbeat();sock=conn.sock;assert sock is not None
    pin=guard.digest(baseline)
    args=(legacy,runtime,name,"exit",baseline,pin)
    # Force the post-reload probe to fail, then retry with a working check.
    checks=iter([True,False])
    try:adopt(*args,lambda:next(checks))
    except RuntimeError:pass
    else:raise AssertionError("failed proof unexpectedly accepted")
    assert old.read_text()==wanted
    assert adopt(*args,proof)
    assert not adopt(*args,proof)
    assert not folder.stat().st_mode & 0o022
    heartbeat();assert conn.sock is sock and not old.exists()
    print("PASS failed proof restored legacy override; migration and retry preserved the authenticated TCP connection",flush=True)
    rollback=work/"rollback";rollback.mkdir(mode=0o700)
    cfg=dict(version=2, trial_id=rollback.name,node_id="fixture",unit=name,
             previous=str(baseline),previous_sha256=pin,candidate=str(candidate),candidate_sha256=pin,
             override=f"[Service]\nExecStart=\nExecStart={candidate} --role exit\n",
             previous_process=guard.running_identity(dict(previous=str(baseline),previous_sha256=pin,unit=name),"restored"),
             boot=guard.boot_id(),start=time.monotonic())
    guard.atomic_write(rollback/"config.json",json.dumps(cfg))
    guard.state(rollback,"armed")
    watcher=threading.Thread(target=guard.run,args=(rollback,runtime),daemon=True)
    watcher.start()
    wait(lambda: guard.read_event(rollback)=="watching")
    guard.running_identity(cfg,"candidate")
    if "--abort" in sys.argv[2:]:
        (rollback/"abort").touch()
    # Hold the candidate without a success marker and let the actual guard expire.
    while guard.read_event(rollback)!="awaiting-restore-proof":
        if not watcher.is_alive() or time.monotonic()-cfg["start"]>=300:
            raise RuntimeError("guard did not restore within five minutes")
        time.sleep(.2)
    assert mark(rollback,proof,phase="restored")
    watcher.join(5)
    elapsed=time.monotonic()-cfg["start"]
    assert not watcher.is_alive() and guard.read_event(rollback)=="reverted"
    assert elapsed<300 and (folder/PERMANENT).read_text()==wanted
    if "--abort" not in sys.argv[2:]:
        assert elapsed>=guard.FAIL_AFTER
    print(f"PASS systemd guard restored the adopted binary and verified authenticated traffic in {elapsed:.2f}s from arming",flush=True)

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as d,contextlib.ExitStack() as stack:
        work=Path(d)
        subprocess.run(["dpkg-deb","-x",sys.argv[1],work],check=True)
        exercise(work,stack,work/"usr/bin")
