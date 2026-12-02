"""Run as a persistent systemd user unit before and throughout a canary."""
import json, os, subprocess, sys, time
from pathlib import Path
root=Path(__file__).resolve().parent
config=json.loads((root/"config.json").read_bytes())
unit=config["unit"]
drop=Path.home()/".config/systemd/user"/(unit+".d")/"zzzzzzzzzz-subscription-trial.conf"
boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
def system(*args):
    subprocess.run(["systemctl","--user",*args],check=True,timeout=30)
def state(value):
    tmp=root/"event.tmp"
    tmp.write_text(value)
    os.replace(tmp,root/"event")
def revert():
    state("restoring")
    drop.unlink(missing_ok=True)
    system("daemon-reload")
    system("restart",unit)
    pid=int(subprocess.check_output(["systemctl","--user","show",unit,"-p","MainPID","--value"]))
    if not Path(f"/proc/{pid}/exe").samefile(config["previous"]):
        raise RuntimeError("previous executable did not restart")
    state("reverted")
def run():
    event=(root/"event").read_text()
    if event in ("reverted","accepted"): return
    if event=="restoring" or boot!=config["boot"]: revert();return
    start=config["start"]
    if event=="armed":
        if drop.exists(): raise RuntimeError("unexpected existing trial override")
        drop.parent.mkdir(exist_ok=True)
        tmp=drop.with_suffix(".tmp")
        tmp.write_text(config["override"])
        state("activating")
        os.replace(tmp,drop)
        system("daemon-reload")
        try: system("restart",unit)
        except Exception: revert();raise
        state("watching")
    elif event=="activating": revert();return
    while True:
        now=time.monotonic()
        try: good=float((root/"good").read_text())
        except (FileNotFoundError,ValueError): good=start
        if not (start<=good<=now): good=start
        # Reserve 15 seconds of the five-minute deadline for the actual restart.
        if (root/"abort").exists() or now-good>=285:
            revert();return
        if now-start>=3600 and now-good<15:
            state("accepted");return
        time.sleep(0.5)
if __name__=="__main__": run()
