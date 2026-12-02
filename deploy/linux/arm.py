import json, os, sys, subprocess, time
from pathlib import Path
unit, candidate, role=sys.argv[1:]
root=Path(__file__).resolve().parent
user=Path.home()/".config/systemd/user"
def system(*args):
    subprocess.run(["systemctl","--user",*args],check=True)
if (root/"config.json").exists(): raise SystemExit("trial already exists")
if role=="drill":
    (user/unit).write_text("[Service]\nExecStart=/usr/bin/sleep infinity\n")
    system("daemon-reload");system("start",unit)
pid=int(subprocess.check_output(["systemctl","--user","show",unit,"-p","MainPID","--value"]))
proc=Path(f"/proc/{pid}")
argv=(proc/"cmdline").read_bytes().rstrip(b"\0").split(b"\0")
if role!="drill" and argv[1:]!=[b"--role",role.encode()]: raise SystemExit("unexpected service arguments")
if not Path(candidate).is_file():raise SystemExit("missing candidate")
drop=user/(unit+".d")/"zzzzzzzzzz-subscription-trial.conf"
if drop.exists():raise SystemExit("prior trial override present")
override="[Service]\nExecStart=\nExecStart="+candidate+" "+("7200" if role=="drill" else "--role "+role)+"\n"
if role=="coordinator" and not any(x.startswith(b"GARLIC_ACCOUNT_AUTHORITY=") and x.split(b"=",1)[1] for x in (proc/"environ").read_bytes().split(b"\0")):
    db=Path.home()/"garlic/registry/subscriptions.sqlite"
    if not db.is_file():raise SystemExit("missing registry")
    override+="Environment=GARLIC_SUBSCRIPTION_DB="+str(db)+"\n"
cfg=dict(unit=unit,previous=str((proc/"exe").resolve(strict=True)),override=override,boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),start=time.monotonic())
(root/"config.json").write_text(json.dumps(cfg))
(root/"event").write_text("armed")
watch="garlic-"+root.name+"-guard.service"
(user/watch).write_text("[Unit]\nDescription=Garlic release rollback\n[Service]\nExecStart=/usr/bin/python3 "+str(root/"guard.py")+"\nRestart=on-failure\nRestartSec=1\n[Install]\nWantedBy=default.target\n")
system("daemon-reload");system("enable","--now",watch)
