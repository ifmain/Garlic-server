"""Exercise the Rust transport against a stock Linux endpoint over loopback SSH forwarding."""
import argparse
import base64
import contextlib
import json
import os
from pathlib import Path
import secrets
import shlex
import socket
import struct
import subprocess
import tempfile

from windows_module_reload import certificates, free_port, wait

# A separate temporary certificate, user, TCP/UDP echo pair and endpoint per run.
HELPER = r"""
import contextlib, json, os, select, socket, socketserver, subprocess, sys, tempfile, threading, time
from pathlib import Path
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)
class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)
cfg = json.loads(sys.stdin.readline())
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="garlic-tt-") as directory, contextlib.ExitStack() as stack:
    root = Path(directory)
    echo = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0),Echo))
    udp = stack.enter_context(socketserver.UDPServer(("127.0.0.1",0),Udp))
    for server in [echo,udp]:
        threading.Thread(target=server.serve_forever,daemon=True).start()
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1",0))
        port = reserve.getsockname()[1]
    for path in ["cert.pem","key.pem","ca.pem"]:
        (root/path).write_text(cfg[path])
    (root/"hosts.toml").write_text('[[main_hosts]]\nhostname="localhost"\ncert_chain_path="cert.pem"\nprivate_key_path="key.pem"\n')
    (root/"credentials.toml").write_text('[[client]]\nusername="fixture"\npassword='+json.dumps(cfg["password"])+'\n')
    (root/"server.toml").write_text(f'listen_address="127.0.0.1:{port}"\nallow_private_network_connections=true\ncredentials_file="credentials.toml"\n[listen_protocols.http2]\n[listen_protocols.quic]\n[forward_protocol.direct]\n')
    proc = subprocess.Popen([cfg["endpoint"],"server.toml","hosts.toml"], cwd=root,
                            stdin=subprocess.DEVNULL, stdout=sys.stderr,stderr=sys.stderr)
    try:
        for i in range(100):
            if proc.poll() is not None: raise RuntimeError("reference endpoint exited")
            try:
                with socket.create_connection(("127.0.0.1",port),.15): break
            except OSError: time.sleep(.05)
        else: raise RuntimeError("reference endpoint startup timed out")
        if cfg.get("h3_test"):
            env = dict(os.environ,GARLIC_TEST_CA=str(root/"ca.pem"),GARLIC_TEST_PORT=str(port),
                       GARLIC_TEST_PASSWORD=cfg["password"],GARLIC_TEST_TCP=f"127.0.0.1:{echo.server_address[1]}",
                       GARLIC_TEST_UDP=f"127.0.0.1:{udp.server_address[1]}")
            subprocess.run([cfg["h3_test"],"--exact","--ignored","reference_h3_tcp_udp"],
                           env=env,stdout=sys.stderr,check=True,timeout=45)
        print(json.dumps([port,echo.server_address[1],udp.server_address[1]]),flush=True)
        select.select([sys.stdin],[],[],120)
    finally:
        proc.terminate()
        proc.wait(timeout=8)
"""

def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        data = sock.recv(size - len(result))
        if not data:
            raise EOFError("proxy closed before echo completed")
        result.extend(data)
    return bytes(result)


def verify_proxy(core, folder, upstream_port, echo_port, password, http3=False, host='localhost', username='fixture', packet_test=None):
    port = free_port()
    local = ("127.0.0.1", port)
    env = dict(os.environ, GARLIC_TRUSTTUNNEL_CA_CERT=str(folder / "ca.pem"))
    with subprocess.Popen([core, "trusttunnel", *(["--http3"] if http3 else []), "proxy", f"https://{host}:{upstream_port}",
                           "--bind", f"127.0.0.1:{port}", "--credentials-stdin"],
                          stdin=subprocess.PIPE, env=env) as process:
        try:
            process.stdin.write(json.dumps({"username":username, "password":password}).encode())
            process.stdin.close()
            def ready():
                with socket.create_connection(local, .4):
                    return True
            wait(ready)
            if packet_test:
                subprocess.run([packet_test,"--ignored","--exact","tunnel::packet_tests::trusttunnel_packet_path"],
                               env=dict(env,GARLIC_TEST_PROXY=f"127.0.0.1:{port}",GARLIC_TEST_ECHO_PORT=str(echo_port)),
                               timeout=25,check=True)
            with socket.create_connection(local, 10) as http, socket.create_connection(local, 10) as socks:
                target = f"127.0.0.1:{echo_port}"
                http.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
                head = bytearray()
                while not head.endswith(b"\r\n\r\n") and len(head) < 4096:
                    head += read_exact(http, 1)
                assert head.startswith(b"HTTP/1.1 200 ") and head.endswith(b"\r\n\r\n")
                socks.sendall(bytes.fromhex("05 01 00"))
                assert read_exact(socks, 2) == bytes.fromhex("05 00")
                socks.sendall(bytes.fromhex("05 01 00 01 7f000001") + struct.pack("!H", echo_port))
                assert read_exact(socks, 10)[:4] == bytes.fromhex("05 00 00 01")
                for stream in (http, socks):
                    payload = os.urandom(65536)
                    stream.sendall(payload)
                    assert read_exact(stream, len(payload)) == payload
                    stream.shutdown(socket.SHUT_WR)
                    assert stream.recv(1) == b""
        finally:
            process.terminate()


def verify(args):
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as cleanup:
        folder = Path(tmp)
        certificates(folder, dns_names=["localhost"])
        password = secrets.token_hex(24)
        ssh = ["ssh","-o","StrictHostKeyChecking=yes","-o","BatchMode=yes","-o","IdentitiesOnly=yes",
               "-o","ConnectTimeout=8","-i",str(args.identity)]
        encoded = base64.b64encode(HELPER.encode()).decode()
        remote = "python3 -c "+shlex.quote("import base64; exec(base64.b64decode("+repr(encoded)+"))")
        helper = cleanup.enter_context(subprocess.Popen(ssh+[args.host,remote],stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE,text=True))
        cleanup.callback(helper.stdin.close)
        cfg = {"endpoint":args.endpoint,"password":password,"h3_test":args.h3_test}
        cfg.update({f:(folder/f).read_text() for f in ["cert.pem","key.pem","ca.pem"]})
        helper.stdin.write(json.dumps(cfg)+"\n")
        helper.stdin.flush()
        report = helper.stdout.readline()
        if not report:
            raise RuntimeError(f"remote fixture exited before readiness (status {helper.wait()})")
        ports = json.loads(report)
        local = free_port()
        forward = cleanup.enter_context(subprocess.Popen(ssh+["-N","-o","ExitOnForwardFailure=yes",
                          "-L",f"127.0.0.1:{local}:127.0.0.1:{ports[0]}",args.host],stdin=subprocess.DEVNULL))
        cleanup.callback(forward.terminate)
        def ready():
            with socket.create_connection(("127.0.0.1",local),.3): return True
        wait(ready)
        env = dict(os.environ,GARLIC_TEST_CA=str(folder/"ca.pem"),GARLIC_TEST_PASSWORD=password,
                   GARLIC_TEST_PORT=str(local),GARLIC_TEST_TCP=f"127.0.0.1:{ports[1]}",
                   GARLIC_TEST_UDP=f"127.0.0.1:{ports[2]}")
        subprocess.run([args.test,"--ignored","--exact","reference_tcp_udp"],env=env,check=True,timeout=45)
        verify_proxy(args.core, folder, local, ports[1], password)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["test","core","host","identity","endpoint"]:
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--h3-test", help="absolute path to the Linux test executable on the SSH host")
    verify(parser.parse_args())
