"""Opt-in exact binary fixture: separate entry, exit worker and coordinator, all on loopback."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import secrets
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

root = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(root/"deploy/linux"),str(root/"tests")]
from windows_module_reload import certificates, free_port, wait
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fleet_role_checks import CoordinatorCheck, DeviceSigner, EntryCheck
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request
import ssl


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        data = bytearray()
        while len(data) < 64:
            packet = self.request.recv(64-len(data))
            if not packet:
                return
            data.extend(packet)
        self.request.sendall(data)


def serve(work, binaries, client):
    tls = work/"tls"
    tls.mkdir()
    certificates(tls)
    ca = tls/"ca.pem"
    env = {k:v for k,v in os.environ.items() if not k.startswith("GARLIC_") and not k.lower().endswith("_proxy")}
    env.update(GARLIC_CA_CERT=str(ca), GARLIC_TLS_CERT=str(tls/"cert.pem"),
               GARLIC_TLS_KEY=str(tls/"key.pem"),GARLIC_INFRA_KEYS_FILE=str(work/"infra.json"),
               GARLIC_DEV_MODE="1",GARLIC_DEV_ALLOW_PRIVATE_PROXY_TARGETS="1",GARLIC_REQUIRE_DEVICE_LEASE="1")
    def cli(*args, env=env, password=None, result=False):
        out = subprocess.run([binaries/"garlic-auth",*args],env=env,cwd=work,check=True,
                             input=password,text=True,stdout=subprocess.PIPE if result else subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,timeout=20)
        return json.loads(out.stdout) if result else None

    cli("keys","init",work/"infra.json","fixture")
    opener = build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))))

    def request(origin,path,body=None,token=None):
        h={"Content-Type":"application/json"}
        if token:
            h["Authorization"]="Bearer "+token
        data=json.dumps(body).encode() if body is not None else None
        with opener.open(Request(origin+path,data=data,headers=h),timeout=2.5) as reply:
            return json.load(reply)

    def node(label, role, stack, *, ingress=None):
        target = work/label
        target.mkdir()
        port = free_port()
        origin = f"https://127.0.0.1:{port}"
        account = target/"users.json"
        db = target/"registry.sqlite"
        node_env = dict(env,GARLIC_DNS_BIND=f"127.0.0.1:{port}",GARLIC_STORAGE_BIND=f"127.0.0.1:{port}",
                        GARLIC_PUBLIC_URL=origin,GARLIC_AUTH_FILE=str(account),GARLIC_SUBSCRIPTION_DB=str(db),
                        GARLIC_STATE_FILE=str(target/"state.json"),GARLIC_STORAGE_STATE_FILE=str(target/"state.json"),
                        GARLIC_NODE_IDENTITY_FILE=str(target/"identity.json"),GARLIC_NODE_LABEL=label,
                        GARLIC_DIRECT_ONLY="0" if ingress else "1")
        if ingress:
            node_env["GARLIC_DNS_URL"]=ingress
        identity=cli("identity","challenge",target/"identity.json",work/"infra.json",label,
                     env=node_env,result=True)["node_id"]
        cli("users","init",account,env=node_env)
        pwd=secrets.token_urlsafe(24)
        cli("users","add",account,"operator","--password-stdin",env=node_env,password=pwd)
        cli("users","role",account,"operator","admin",env=node_env)
        logfile=target/"fixture.log"
        log=stack.enter_context(logfile.open("w"))
        proc=subprocess.Popen([binaries/"garlic-server","--role",role],env=node_env,cwd=target,stdout=log,stderr=log)
        stack.callback(proc.wait,timeout=8)
        stack.callback(proc.terminate)
        wait(lambda:request(origin,"/v1/auth/info"),timeout=8)
        return origin,db,pwd,identity,logfile

    with contextlib.ExitStack() as stack:
        authority, db, admin_password, _, _ = node("fixture-coordinator","coordinator",stack)
        admin=request(authority,"/v1/auth/login",{"username":"operator","password":admin_password})["token"]
        alias=request(authority,"/v1/auth/users",{"action":"create","username":"coordinator_canary"},admin)["token"]
        owner=request(authority,"/v1/auth/me",token=alias)["user"]
        active, revoked=(Ed25519PrivateKey.generate() for _ in range(2))
        signer = lambda k: DeviceSigner(k.public_key().public_bytes_raw(), k.sign)
        a,r=signer(active),signer(revoked)
        scope="1"*32
        with sqlite3.connect(db) as conn:
            conn.executescript((root/"registry/src/schema.sql").read_text())
            conn.execute("INSERT INTO subscriptions VALUES (?,?,?)",(scope,"fixture",5))
            conn.execute("INSERT INTO account_aliases VALUES (?,?,?)",(owner["user_id"],scope,owner["username"]))
            conn.executemany("INSERT INTO devices VALUES(?,?,?,1,NULL,?)",
                             [(a.public,scope,"valid",None),(r.public,scope,"revoked",2)])
        if not CoordinatorCheck(authority,ca,alias,scope,a,r)():
            raise RuntimeError("coordinator workload did not validate")
        print("coordinator: exact role binary, Alias + fresh Ed25519 device + rejected revoked device",flush=True)

        ingress, _, admin_password, _, _ = node("fixture-entry","entry",stack)
        operator=request(ingress,"/v1/auth/login",{"username":"operator","password":admin_password})["token"]
        key=request(ingress,"/v1/auth/users",{"action":"create","username":"entry_canary"},operator)["token"]
        _,_,_,exit_id,exit_log=node("fixture-exit","exit",stack,ingress=ingress)
        wait(lambda:exit_log.read_text().count("Authenticated worker ready") >= 2,timeout=10)
        echo=stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0),Echo))
        thread=threading.Thread(target=echo.serve_forever,daemon=True)
        thread.start()
        stack.callback(echo.shutdown)
        with client.open("rb") as handle:
            digest=hashlib.file_digest(handle,"sha256").hexdigest()
        if not EntryCheck(ingress,ca,key,exit_id,echo.server_address[1],client,digest)():
            raise RuntimeError("entry workload did not validate")
        print("entry: exact role binary + pinned exit worker + authenticated ingress nonce route",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-bins",type=Path,required=True)
    parser.add_argument("--client",type=Path,required=True)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="garlic-role-proof-") as temp:
        serve(Path(temp),args.server_bins.resolve(strict=True),args.client.resolve(strict=True))
