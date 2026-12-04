"""Run one authority-side registry publication or download-grant renewal."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import time



def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        stage = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            os.replace(stage, path)
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            stage.unlink(missing_ok=True)


def sync(base, s3, bucket, publisher, now=time.time, *, exporter=None):
    exporter = exporter or base / "registry-snapshot"
    backup = base.parent / "registry-backup"
    backup.mkdir(mode=0o700, exist_ok=True)
    state_path = base / "s3-sync-state.json"
    grants_path = base / "snapshot-downloads.json"
    cfg = json.loads((base / "snapshot-recipient.json").read_bytes())
    scope = cfg["scope"]
    status_scope = hashlib.sha256(b"garlic-node-status-v1\0" + bytes.fromhex(scope)).hexdigest()[:32]
    status_key = "s/" + status_scope
    with (base / "snapshot-export.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        db = sqlite3.connect((base / "subscriptions.sqlite").as_uri()+"?mode=ro", uri=True)
        try:
            db.execute("BEGIN")
            image = db.serialize()
        finally:
            db.close()
        digest = hashlib.sha256(image).hexdigest()
        state = json.loads(state_path.read_bytes()) if state_path.exists() else {}
        grants = json.loads(grants_path.read_bytes()) if grants_path.exists() else {}
        same = (not state.get("pending") and state.get("digest") == digest and state.get("publisher") == publisher
                and state.get("bucket") == bucket and state.get("recipient") == cfg
                and state.get("status_scope") == status_scope and (backup / "node-status.age").is_file()
                and (backup / "registry.sqlite.age").is_file())
        if same:
            names = state["scopes"]
            if grants_path.exists() and set(names) == set(grants) and all(
                    grant.get("expires_at", 0) > now()+900
                    and grant.get("node_status", {}).get("expires_at", 0) > now()+900
                    and grant["node_status"].get("scope") == status_scope
                    and grant["node_status"].get("publisher") == publisher
                    for grant in grants.values()):
                return "current"
        else:
            # One immutable committed image feeds both exports and the retry marker.
            with tempfile.TemporaryDirectory(dir="/dev/shm") as folder:
                tmp = Path(folder)
                source = tmp / "registry.sqlite"
                source.write_bytes(image)
                cmd = [exporter]
                args = [source, scope, cfg["recipient"], base / "snapshot-signing.seed"]
                out = tmp / "objects"
                pin = subprocess.check_output(cmd+["export",*args,out]).decode().strip()
                if pin != publisher:
                    raise RuntimeError("publisher pin mismatch")
                full = tmp / "full.age"
                subprocess.run(cmd+["backup-db",*args,full],check=True)
                replace(backup / "registry.sqlite.age",full.read_bytes())
                previous = set(state.get("scopes", [])) | set(grants)
                attempted = {item.name for item in out.iterdir() if item.name != scope}
                # Retry partial writes even if the source database is subsequently restored.
                replace(state_path,json.dumps({"pending":True,"scopes":sorted(previous | attempted)}).encode())
                status = tmp / "status.age"
                subprocess.run(cmd+["export-status",source,status_scope,cfg["recipient"],base/"snapshot-signing.seed",status],check=True)
                status_data = status.read_bytes()
                s3.put_object(Bucket=bucket, Key=status_key, Body=status_data)
                body = s3.get_object(Bucket=bucket, Key=status_key)["Body"]
                try:
                    if body.read(len(status_data)+1) != status_data:
                        raise RuntimeError("download differs from encrypted backup")
                finally:
                    body.close()
                replace(backup / "node-status.age", status_data)
                names = []
                for item in sorted(out.iterdir(),key=lambda p:p.name==scope):
                    data = item.read_bytes()
                    replace(backup / item.name,data)
                    s3.put_object(Bucket=bucket, Key=item.name, Body=data)
                    body = s3.get_object(Bucket=bucket, Key=item.name)["Body"]
                    try:
                        if body.read(len(data)+1) != data:
                            raise RuntimeError("download differs from encrypted backup")
                    finally:
                        body.close()
                    if item.name != scope:
                        names.append(item.name)
                for obsolete in sorted(previous - set(names)):
                    if obsolete == scope or not re.fullmatch("[a-f0-9]{32}",obsolete):
                        raise RuntimeError("invalid retired subscription scope")
                    s3.delete_object(Bucket=bucket, Key=obsolete)
                    (backup / obsolete).unlink(missing_ok=True)
        expires = int(now()) + 3600
        status_grant = {"scope":status_scope,"publisher":publisher,"expires_at":expires,
                        "url":s3.generate_presigned_url("get_object",Params={"Bucket":bucket,"Key":status_key},ExpiresIn=3600)}
        grants = {name: {
            "scope":name,"publisher":publisher,"expires_at":expires,
            "node_status":status_grant,
            "url":s3.generate_presigned_url("get_object",Params={"Bucket":bucket,"Key":name},ExpiresIn=3600),
        } for name in names}
        replace(grants_path,json.dumps(grants).encode())
        replace(state_path,json.dumps({"digest":digest,"scopes":names,"bucket":bucket,
                                       "publisher":publisher,"recipient":cfg,"status_scope":status_scope}).encode())
        return "renewed" if same else "published"


if __name__ == "__main__":
    from boto3.session import Session
    from botocore.config import Config

    os.umask(0o077)
    directory = Path.home() / "garlic/registry"
    cfg = json.loads((directory / "s3-sync.json").read_bytes())
    client = Session(aws_access_key_id=cfg["access_key"],aws_secret_access_key=cfg["secret_key"],
                     region_name="ru-central1").client("s3",endpoint_url="https://storage.yandexcloud.net",
                     config=Config(signature_version="s3v4",connect_timeout=8,read_timeout=30,
                                   retries={"total_max_attempts":3}))
    print(sync(directory, client, cfg["bucket"], cfg["publisher"],
               exporter=os.environ.get("GARLIC_REGISTRY_SNAPSHOT_TOOL")))
