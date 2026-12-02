"""Export on the authority, back up signed ciphertext, and publish it to private S3."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from types import SimpleNamespace

from sync_snapshot import AGE_HEADER, MAX_SIZE, synchronize

REMOTE = r"""
import fcntl, json, os, subprocess, sys, tempfile
from pathlib import Path
os.umask(0o077)
scope,recipient,init=sys.argv[1:]
base=Path.home()/"garlic"/"registry"
seed=base/"snapshot-signing.seed"
config=base/"snapshot-recipient.json"
with (base/"snapshot-export.lock").open("a+b") as lock:
    fcntl.flock(lock,fcntl.LOCK_EX)
    def initialize(path,data):
        if not path.exists():
            if init != "yes": raise RuntimeError("publisher not initialized")
            with tempfile.NamedTemporaryFile(dir=base,delete=False) as f:
                tmp=Path(f.name)
                try:
                    f.write(data); f.flush(); os.fsync(f.fileno())
                    os.link(tmp,path)
                finally: tmp.unlink(missing_ok=True)
    initialize(seed,os.urandom(32))
    expected={"scope":scope,"recipient":recipient}
    initialize(config,json.dumps(expected).encode())
    if json.loads(config.read_bytes()) != expected: raise RuntimeError("administrator binding differs")
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        out=Path(tmp)/"snapshots"
        pin=subprocess.check_output([base/"registry-snapshot","export",base/"subscriptions.sqlite",scope,recipient,seed,out]).strip()
        backup=base.parent/"registry-backup"
        backup.mkdir(mode=0o700,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=backup) as staging:
            image=Path(staging)/"registry.sqlite.age"
            subprocess.run([base/"registry-snapshot","backup-db",base/"subscriptions.sqlite",scope,recipient,seed,image],check=True)
            os.replace(image,backup/image.name)
            fd=os.open(backup,os.O_RDONLY)
            try: os.fsync(fd)
            finally: os.close(fd)
        names=sorted(out.iterdir(),key=lambda p:p.name==scope)
        stream=sys.stdout.buffer
        stream.write(pin+b"\n"+str(len(names)).encode()+b"\n")
        for path in names:
            blob=path.read_bytes()
            stream.write(path.name.encode()+b" "+str(len(blob)).encode()+b"\n"+blob)
        stream.flush()
        # Hold the authority lock until every S3 upload and local check is finished.
        length=sys.stdin.buffer.readline(16).strip()
        if not length: sys.exit(0)
        n=int(length)
        if not 0<n<=8*1024*1024: raise ValueError("invalid download grant set")
        grants=sys.stdin.buffer.read(n)
        if len(grants)!=n or set(json.loads(grants))!={p.name for p in names if p.name!=scope}:
            raise ValueError("download grant scopes differ")
        pending=Path(tmp)/"downloads.json"
        with pending.open("wb") as file:
            file.write(grants); file.flush(); os.fsync(file.fileno())
        os.replace(pending, base/"snapshot-downloads.json")
        fd=os.open(base,os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
"""

def read_grant(bucket, scope, publisher):
    lifetime=3600
    expires=int(time.time())+lifetime
    result=subprocess.run(["yc","storage","s3","presign",f"s3://{bucket}/{scope}",
                           "--expires-in",str(lifetime),"--http-method","GET"],
                          capture_output=True,check=True,timeout=45)
    url=result.stdout.decode().strip()
    parsed=urlsplit(url)
    if parsed.scheme!="https" or not parsed.hostname or not parsed.query:
        raise ValueError("unexpected signed download URL")
    return {"scope":scope,"publisher":publisher,"url":url,"expires_at":expires}

def publish(args):
    profile=json.loads(args.profile.read_text(encoding="utf-8-sig"))
    scope,recipient=profile["scope"],profile["recipient"]
    if not re.fullmatch("[a-f0-9]{32}",scope) or not re.fullmatch("age1[a-z0-9]{58}",recipient):
        raise ValueError("invalid scope or recipient in administrator profile")
    pin=args.profile.with_name("publisher.pub")
    if not pin.exists() and not args.initialize:
        raise ValueError("initialize the trusted publisher first")
    cmd=["ssh","-T","-o","StrictHostKeyChecking=yes","-o","IdentitiesOnly=yes","-o","BatchMode=yes",
         "-o","ConnectTimeout=10","-o","ServerAliveInterval=15","-i",str(args.identity),"--",args.host,
         shlex.join(["python3","-c",REMOTE,scope,recipient,"yes" if args.initialize else "no"])]
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
        try:
            publisher=proc.stdout.readline(66).decode().strip()
            if not re.fullmatch("[a-f0-9]{64}",publisher):
                raise ValueError("authority export failed")
            if args.initialize and not pin.exists():
                with pin.open("x",encoding="ascii") as f: f.write(publisher+"\n")
            if pin.read_text().strip()!=publisher: raise ValueError("publisher identity changed")
            count=int(proc.stdout.readline(16))
            if not 1<=count<=100000: raise ValueError("invalid export count")
            with tempfile.TemporaryDirectory() as work:
                files={}
                for _ in range(count):
                    name,n=proc.stdout.readline(64).decode().strip().split(" ")
                    size=int(n)
                    if not re.fullmatch("[a-f0-9]{32}",name) or name in files or not 1<=size<=MAX_SIZE:
                        raise ValueError("invalid object")
                    data=proc.stdout.read(size)
                    if not data.startswith(AGE_HEADER) or len(data)!=size: raise ValueError("incomplete export")
                    path=Path(work)/name
                    path.write_bytes(data)
                    files[name]=path
                if scope not in files: raise ValueError("missing administrator object")
                for name,path in files.items():
                    synchronize(SimpleNamespace(mode="publish",scope=name,source=path,bucket=args.bucket,
                                                host=args.host,identity=args.identity))
                    check=Path(work)/"download.age"
                    subprocess.run(["yc","storage","s3","cp",f"s3://{args.bucket}/{name}",str(check),"--quiet"],check=True,timeout=120)
                    if check.read_bytes()!=path.read_bytes(): raise ValueError("S3 round-trip mismatch")
                    check.unlink()
                grants={name:read_grant(args.bucket,name,publisher) for name in files if name!=scope}
                data=json.dumps(grants,separators=(",",":")).encode()
                proc.stdin.write(str(len(data)).encode()+b"\n"+data)
                proc.stdin.flush()
        finally:
            proc.stdin.close()
            proc.stdout.close()
        if proc.wait(timeout=15): raise RuntimeError("remote exporter failed")
    print(f"Published and verified {count} encrypted objects.")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile",type=Path,required=True)
    p.add_argument("--identity",type=Path,required=True)
    p.add_argument("--host",required=True)
    p.add_argument("--bucket",required=True)
    p.add_argument("--initialize",action="store_true",help="bind the first publisher to this administrator profile")
    publish(p.parse_args())
