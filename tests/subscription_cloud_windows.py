"""Verify direct encrypted subscription reads using the Windows package and a temporary TLS object store."""
import argparse
import base64
import contextlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from windows_module_reload import certificates


def run(folder, core, exporter, schema, bucket, gui, screens):
    certificates(folder)
    env = dict(os.environ, GARLIC_CLIENT_CONFIG=str(folder/"client.json"), GARLIC_CA_CERT=str(folder/"ca.pem"),
               APPDATA=str(folder), LOCALAPPDATA=str(folder))
    def cli(*args, secret=None, check=True):
        return subprocess.run([core,*args],input=secret,text=True,capture_output=True,env=env,check=check,timeout=30)
    key = secrets.token_urlsafe(27)
    state = {"calls":0,"gets":0,"healthy":True,"leaked":False}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            if self.path == "/v1/subscription/me":
                state["calls"]+=1
                if not state["healthy"] or self.headers.get("Authorization")!="Bearer "+key:
                    self.send_error(403)
                    return
                data=json.dumps(state["live"]).encode()
            elif self.path=="/object?fixture=1":
                state["gets"]+=1
                state["leaked"] |= self.headers.get("Authorization") is not None
                data=state["cipher"]
            elif self.path == "/node-status?fixture=1":
                state["leaked"] |= self.headers.get("Authorization") is not None
                data = state["status_cipher"]
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    with contextlib.ExitStack() as cleanup:
        def origin():
            server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(folder/"cert.pem",folder/"key.pem")
            server.socket=tls.wrap_socket(server.socket,server_side=True)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            cleanup.callback(server.server_close)
            cleanup.callback(server.shutdown)
            return f"https://127.0.0.1:{server.server_port}", server
        (authority, authority_server), (storage, _) = origin(), origin()
        cli("set-key","--key-stdin",authority,secret=key)
        code=json.loads(cli("subscription","pair-code").stdout)["code"].rsplit(":",1)[1]
        installation=base64.urlsafe_b64decode(code+"===")[:32]
        scope=str(uuid.uuid4())
        path=folder/"subscriptions.sqlite"
        with contextlib.closing(sqlite3.connect(path)) as db,db:
            db.executescript(schema.read_text())
            db.execute("INSERT INTO subscriptions VALUES (?,?,?)",(scope,"shared",5))
            db.execute("INSERT INTO devices VALUES(?,?,?,1,NULL,NULL)",(installation,scope,"desktop"))
        recipient=json.loads(subprocess.check_output([exporter,"new-recipient"]))["public"]
        seed=folder/"seed"
        seed.write_bytes(secrets.token_bytes(32))
        out=folder/"objects"
        pin=subprocess.check_output([exporter,"export",path,uuid.uuid4().hex,recipient,seed,out],text=True).strip()
        compact=uuid.UUID(scope).hex
        state["cipher"]=(out/compact).read_bytes()
        download_url=storage+"/object?fixture=1"
        if bucket:
            remote=f"s3://{bucket}/{compact}"
            def put():
                subprocess.run(["yc","storage","s3","cp",str(out/compact),remote,"--quiet"],check=True,timeout=60)
            put()
            cleanup.callback(subprocess.run,["yc","storage","s3","rm",remote,"--quiet"],check=True,timeout=60)
            download_url=subprocess.check_output(["yc","storage","s3","presign",remote,"--expires-in","600"],text=True,timeout=60).strip()
        state["live"]={"id":scope,"display_name":"shared","device_limit":5,"active_devices":1,
                       "devices":[{"id":installation.hex(),"name":"desktop"}],
                       "snapshot_download":{"url":download_url,"scope":compact,
                                            "publisher":pin,"expires_at":int(time.time())+600}}
        if not bucket:
            status_scope = uuid.uuid4().hex
            def export_status():
                target = folder/f"node-status-{uuid.uuid4().hex}.age"
                subprocess.run([exporter,"export-status",path,status_scope,recipient,seed,target],check=True)
                state["status_cipher"] = target.read_bytes()
            export_status()
            state["live"]["snapshot_download"]["node_status"] = {
                "scope":status_scope,"url":storage+"/node-status?fixture=1",
                "publisher":pin,"expires_at":int(time.time())+600}
        assert json.loads(cli("subscription","view").stdout)["display_name"]=="shared"
        assert (folder/"client.subscription-download.json").is_file(), "verified grant missing"
        if not bucket:
            ciphertext=state["cipher"]
            state["cipher"]=b"broken"
            fallback=json.loads(cli("subscription","view").stdout)
            assert fallback["id"]==scope and "source" not in fallback
            state["cipher"]=ciphertext
            cli("subscription","view")
        authority_server.shutdown()
        authority_server.server_close()
        state["healthy"]=False
        calls=state["calls"]
        got=json.loads(cli("subscription","view").stdout)
        assert got["source"]=="object_storage" and got["devices"][0]["id"]==installation.hex()
        if not bucket:
            for enabled in (True, False):
                with contextlib.closing(sqlite3.connect(path)) as db, db:
                    db.execute("CREATE TABLE IF NOT EXISTS node_maintenance(node TEXT PRIMARY KEY NOT NULL) STRICT")
                    if enabled:
                        db.execute("INSERT INTO node_maintenance VALUES('s1')")
                    else:
                        db.execute("DELETE FROM node_maintenance WHERE node='s1'")
                export_status()
                got = json.loads(cli("subscription","view").stdout)
                assert got["source"] == "object_storage"
                assert got["maintenance_nodes"] == (["s1"] if enabled else [])
            print("PASS packaged Windows client follows separate encrypted maintenance object while authority is offline")
        assert state["calls"]==calls and not state["leaked"]
        if gui:
            screens.mkdir(parents=True,exist_ok=True)
            subprocess.run([gui,"--verify-ui",screens],env=env,cwd=folder,check=True,timeout=150)
            assert all((screens/f"{theme}-devices.png").is_file() for theme in ("light","dark"))
            assert state["calls"]==calls
        state["cipher"]=state["cipher"][:-10]
        if bucket:
            (out/compact).write_bytes(state["cipher"])
            put()
        assert cli("subscription","view",check=False).returncode
        with contextlib.closing(sqlite3.connect(path)) as db,db:
            db.execute("UPDATE devices SET revoked_at=2 WHERE installation_key=?",(installation,))
        out=folder/"revoked"
        subprocess.run([exporter,"export",path,uuid.uuid4().hex,recipient,seed,out],stdout=subprocess.DEVNULL,check=True)
        state["cipher"]=(out/compact).read_bytes()
        if bucket:
            put()
        assert cli("subscription","view",check=False).returncode, "revoked installation read a new snapshot"
        cli("set-key","--key-stdin",authority,secret=secrets.token_urlsafe(27))
        gets=state["gets"]
        assert cli("subscription","view",check=False).returncode and state["gets"]==gets


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("core","exporter","schema"): parser.add_argument(name,type=Path)
    parser.add_argument("--bucket")
    parser.add_argument("--gui",type=Path)
    parser.add_argument("--screenshots",type=Path)
    args=parser.parse_args()
    if args.gui and not args.screenshots: parser.error("--gui requires --screenshots")
    with tempfile.TemporaryDirectory() as work:
        run(Path(work),args.core.resolve(),args.exporter.resolve(),args.schema.resolve(),args.bucket,args.gui.resolve() if args.gui else None,
            args.screenshots.resolve() if args.screenshots else None)
    print("PASS signed device snapshot, unavailable authority, corrupt object and profile isolation")
