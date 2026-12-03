"""Run a real Garlic exit and the packaged Rust TrustTunnel client on loopback."""
import contextlib, json, os, secrets, socketserver, ssl, subprocess, sys, tempfile, threading, uuid
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, HTTPSHandler, Request

from windows_module_reload import certificates, Echo, free_port, wait
from trusttunnel_reference import verify_proxy


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def verify(bins, work, packet_test, tun_test):
    certificates(work, dns_names=["localhost"])
    port = free_port()
    origin = f"https://localhost:{port}"
    env = {k:v for k,v in os.environ.items() if not k.startswith("GARLIC_")}
    env.update(GARLIC_STORAGE_BIND=f"127.0.0.1:{port}", GARLIC_PUBLIC_URL=origin,
               GARLIC_CA_CERT=str(work/"ca.pem"), GARLIC_TLS_CERT=str(work/"cert.pem"), GARLIC_TLS_KEY=str(work/"key.pem"),
               GARLIC_NODE_LABEL="fixture", GARLIC_NODE_IDENTITY_FILE=str(work/"identity.json"), GARLIC_STORAGE_STATE_FILE=str(work/"state.json"), GARLIC_AUTH_FILE=str(work/"users.json"),
               GARLIC_INFRA_KEYS_FILE=str(work/"keys.json"), GARLIC_DIRECT_ONLY="1", GARLIC_DEV_MODE="1",
               GARLIC_DEV_ALLOW_PRIVATE_PROXY_TARGETS="1", GARLIC_REQUIRE_DEVICE_LEASE="1")
    def cli(*args, secret=None):
        subprocess.run([bins/"garlic-auth.exe",*args],cwd=work,env=env,input=secret,text=True,stdout=subprocess.DEVNULL,check=True)
    password = secrets.token_urlsafe(24)
    cli("keys","init",work/"keys.json","fixture")
    cli("identity","challenge",work/"identity.json",work/"keys.json","fixture")
    cli("users","init",work/"users.json")
    cli("users","add",work/"users.json","fixture","--password-stdin",secret=password)
    opener=build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=work/"ca.pem")))
    def request(path, body=None, token=None):
        headers={"Content-Type":"application/json"}
        if token: headers["Authorization"]="Bearer "+token
        with opener.open(Request(origin+path,data=None if body is None else json.dumps(body).encode(),headers=headers),timeout=4) as r:
            return json.load(r)
    with contextlib.ExitStack() as stack:
        proc=subprocess.Popen([bins/"garlic-server.exe","--role","exit"],env=env,cwd=work)
        stack.callback(proc.wait,10);stack.callback(proc.terminate)
        wait(lambda:request("/v1/auth/info"))
        token=request("/v1/auth/login",{"username":"fixture","password":password})["token"]
        lease=request("/v1/auth/device/claim",{"device_id":str(uuid.uuid4())},token)["token"]
        core=bins/"garlic-internal-network.exe"
        def check(user, session):
            return subprocess.run([core,"trusttunnel","check",origin,"--credentials-stdin"],
                input=json.dumps({"username":user,"password":session}),text=True,capture_output=True,timeout=12,
                env=dict(env,GARLIC_TRUSTTUNNEL_CA_CERT=str(work/"ca.pem"))).returncode
        assert check(lease,token)==0
        assert check("wrong",token)!=0 and check(lease,"wrong")!=0
        echo=stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0),Echo))
        threading.Thread(target=echo.serve_forever,daemon=True).start();stack.callback(echo.shutdown)
        verify_proxy(core,work,port,echo.server_address[1],token,username=lease,packet_test=tun_test)
        udp = stack.enter_context(socketserver.UDPServer(("127.0.0.1", 0), UdpEcho))
        threading.Thread(target=udp.serve_forever, daemon=True).start()
        stack.callback(udp.shutdown)
        packet_env = dict(env, GARLIC_TEST_CA=str(work/"ca.pem"), GARLIC_TEST_PORT=str(port),
                          GARLIC_TEST_TCP=f"127.0.0.1:{echo.server_address[1]}",
                          GARLIC_TEST_UDP=f"127.0.0.1:{udp.server_address[1]}",
                          GARLIC_TEST_USER=lease, GARLIC_TEST_PASSWORD=token)
        subprocess.run([packet_test, "--ignored", "--exact", "reference_tcp_udp"],
                       env=packet_env, timeout=30, check=True)
        request("/v1/auth/device/release",{"token":lease},token)
        assert check(lease,token)!=0


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(sys.argv[1]).resolve(), Path(tmp), Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve())
    print("PASS Garlic exit: device lease, TrustTunnel HTTPS and SOCKS5 traffic, half-close and revocation")
