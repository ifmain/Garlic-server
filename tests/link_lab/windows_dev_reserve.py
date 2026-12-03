"""Run only in Windows Sandbox with the fixture publisher and a test IPv4 address."""
import base64
import contextlib
import ipaddress
import json
import os
import pathlib
import secrets
import socket
import socketserver
import subprocess
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def verify(work, port, session, audience, echo_port, device):
    if os.name != "nt" or os.environ.get("USERNAME","").lower() != "wdagutilityaccount":
        raise RuntimeError("The Wintun test requires Windows Sandbox")
    core = pathlib.Path(os.environ["GARLIC_TEST_WINDOWS_DEV_CORE"]).resolve()
    env = dict(os.environ, GARLIC_CLIENT_CONFIG=str(work/"client.json"))
    primary = "https://primary.invalid"
    def run(*args, data=None):
        return subprocess.run([core,*args], input=data, text=True, capture_output=True, env=env, check=True, timeout=15)
    run("set-key","--key-stdin",primary,data=session)
    encode = lambda b: base64.b64encode(b).decode("ascii")
    public = device.public_key().public_bytes_raw()
    pkcs8 = bytes.fromhex("3051020101300506032b657004220420")+device.private_bytes_raw()+bytes.fromhex("812100")+public
    protect = """Add-Type -AssemblyName System.Security
$v=[Text.Encoding]::UTF8.GetBytes([Console]::ReadLine())
$b=[Security.Cryptography.ProtectedData]::Protect($v,$null,'CurrentUser')
[Convert]::ToBase64String($b)"""
    protected = subprocess.run(["powershell","-NoProfile","-Command",protect],
        input=base64.urlsafe_b64encode(pkcs8).decode().rstrip("="), text=True, capture_output=True,
        check=True, timeout=15).stdout.strip().replace("+","-").replace("/","_").rstrip("=")
    (work/"client.installation-key.json").write_text(json.dumps("dpapi:"+protected))
    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.create_connection(("127.0.0.1",port),timeout=7) as remote:
                remote.settimeout(None)
                def copy(a,b):
                    try:
                        while packet:=a.recv(65536):
                            b.sendall(packet)
                    except OSError:
                        pass
                    with contextlib.suppress(OSError):
                        b.shutdown(socket.SHUT_WR)
                th=threading.Thread(target=copy,args=(self.request,remote),daemon=True)
                th.start()
                copy(remote,self.request)
                th.join(3)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads=True
    with Server(("192.0.2.5",0),Relay) as relay, contextlib.ExitStack() as stack:
        threading.Thread(target=relay.serve_forever,daemon=True).start()
        stack.callback(relay.shutdown)
        origin=f"https://192.0.2.5:{relay.server_address[1]}"
        raw=json.dumps(dict(version=1,ordinary_origin=primary,reserve_origin=origin,audience=audience,
            ca_der=encode((work/"ca.der").read_bytes()),leaf_der=encode((work/"leaf.der").read_bytes()),
            addresses=["192.0.2.5"],expires_at=int(time.time())+600)).encode()
        key=Ed25519PrivateKey.from_private_bytes(bytes([49])*32)
        file=work/"signed-profile.json"
        file.write_text(json.dumps(dict(payload=encode(raw),signature=encode(key.sign(b"Garlic Android HTTPS reserve profile v1\0"+raw)))))
        result=json.loads(run("trusttunnel","dev-install",str(file)).stdout)
        assert result["origin"]==origin
        installed=work/"client.https-reserve.approved.json"
        assert installed.read_bytes()==file.read_bytes()
        invalid=json.loads(file.read_text())
        invalid["signature"]=encode(bytes(64))
        bad=work/"invalid-profile.json"
        bad.write_text(json.dumps(invalid))
        try:
            run("trusttunnel","dev-install",str(bad))
            raise AssertionError("Invalid replacement was installed")
        except subprocess.CalledProcessError:
            assert installed.read_bytes()==file.read_bytes()
        sessions_file=work/"client.sessions.json"
        saved=json.loads(sessions_file.read_bytes())
        saved["entries"][primary]["expires_at"]=int(time.time())-1
        sessions_file.write_text(json.dumps(saved))
        print("PASS signed reserve imported with a DPAPI installation identity",flush=True)
        for mode in ("dev-proxy","dev"):
            proc=subprocess.Popen([core,"trusttunnel",mode],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=None,text=True,env=env)
            deadline=threading.Timer(120,proc.kill)
            deadline.start()
            try:
                for line in proc.stdout:
                    try:
                        ready=json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(ready,dict) and ready.get("state")=="ready":
                        break
                else:
                    raise AssertionError(f"{mode} has no ready event, exit={proc.poll()}")
                assert ready["state"]=="ready" and ready["route"]=="personal-https-reserve" and ready["host"]==origin
                if mode=="dev-proxy":
                    host,local=ready["proxy"].rsplit(":",1)
                    sock=socket.create_connection((host,int(local)),4)
                    with sock.makefile("rb",buffering=0) as response:
                        sock.sendall(b"CONNECT localhost:"+str(echo_port).encode()+b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        assert response.readline().split()[1]==b"200"
                        while True:
                            header=response.readline(8192)
                            if header==b"\r\n": break
                            if not header: raise EOFError("Proxy closed during CONNECT response")
                else:
                    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as dns:
                        dns.settimeout(4)
                        dns.sendto(bytes.fromhex("a28b01000001000000000000")+b"\x09localhost\x00\x00\x01\x00\x01",("1.1.1.1",53))
                        reply=dns.recv(4096)
                    addr=ipaddress.ip_address(reply[-4:])
                    assert addr in ipaddress.ip_network("198.18.0.0/15")
                    sock=socket.create_connection((str(addr),echo_port),5)
                with sock, sock.makefile("rb") as stream:
                    sock.settimeout(5)
                    payload=secrets.token_bytes(8192)
                    sock.sendall(payload)
                    assert stream.read(len(payload))==payload
                print(f"PASS Windows {mode} returned 8192 random bytes with primary.invalid offline",flush=True)
            finally:
                if proc.poll() is None:
                    proc.communicate("stop\n",timeout=30)
                deadline.cancel()
            assert proc.returncode==0
        run("signout")
        assert not installed.exists()
