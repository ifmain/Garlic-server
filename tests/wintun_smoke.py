"""Run only on the disposable Windows CI guest. Uses a new user and loopback exit."""
import contextlib, ctypes, ipaddress, json, os, queue, secrets, socket, socketserver, ssl, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
from urllib.request import build_opener,Request,ProxyHandler,HTTPSHandler
from windows_module_reload import certificates, Echo, wait
assert os.environ.get("GITHUB_ACTIONS")=="true" and ctypes.windll.shell32.IsUserAnAdmin()
bins=Path(sys.argv[1]).resolve()
origin="https://127.0.0.1:9445"
def probe(port):
    # This explicit DNS request enters the Wintun interface. The returned synthetic
    # address can reach the random echo port only through the Rust exit.
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as dns:
        dns.settimeout(4)
        dns.sendto(bytes.fromhex("a28b01000001000000000000")+b"\x09localhost\x00\x00\x01\x00\x01",("1.1.1.1",53))
        answer=dns.recv(4096)
    assert answer[:2]==bytes.fromhex("a28b") and answer[2]&128 and answer[3]&15==0
    address=ipaddress.ip_address(answer[-4:])
    assert address in ipaddress.ip_network("198.18.0.0/15"),f"Unexpected synthetic address {address}"
    with socket.create_connection((str(address),port),4) as connection:
        data=secrets.token_bytes(8192)
        connection.sendall(data)
        with connection.makefile("rb") as reader:assert reader.read(len(data))==data
    print("8192 random bytes echoed via Wintun, tun2proxy and authenticated Rust "+sys.argv[2]+"",flush=True)
with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
    work=Path(tmp);certificates(work,dns_names=["localhost"])
    env=dict(os.environ,GARLIC_STORAGE_BIND="127.0.0.1:9445",GARLIC_PUBLIC_URL=origin,GARLIC_CA_CERT=str(work/"ca.pem"),GARLIC_TLS_CERT=str(work/"cert.pem"),GARLIC_TLS_KEY=str(work/"key.pem"),
        GARLIC_NODE_LABEL="ci",GARLIC_NODE_IDENTITY_FILE=str(work/"identity.json"),GARLIC_STORAGE_STATE_FILE=str(work/"state.json"),GARLIC_AUTH_FILE=str(work/"users.json"),
        GARLIC_INFRA_KEYS_FILE=str(work/"keys.json"),GARLIC_DIRECT_ONLY="1",GARLIC_DEV_MODE="1",GARLIC_DEV_ALLOW_PRIVATE_PROXY_TARGETS="1",GARLIC_REQUIRE_DEVICE_LEASE="1",GARLIC_CLIENT_CONFIG=str(work/"client.json"))
    def cli(*args,secret=None):
        subprocess.run([bins/"garlic-auth.exe",*args],cwd=work,env=env,input=secret,text=True,stdout=subprocess.DEVNULL,check=True)
    password=secrets.token_urlsafe(24)
    cli("keys","init",work/"keys.json","ci")
    cli("identity","challenge",work/"identity.json",work/"keys.json","ci")
    cli("users","init",work/"users.json")
    cli("users","add",work/"users.json","test","--password-stdin",secret=password)
    exit_process=subprocess.Popen([bins/"garlic-server.exe","--role","exit"],cwd=work,env=env)
    stack.callback(exit_process.wait,10);stack.callback(exit_process.terminate)
    opener=build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=work/"ca.pem")))
    def request(path,body=None):
        with opener.open(Request(origin+path,data=None if body is None else json.dumps(body).encode(),headers={"Content-Type":"application/json"}),timeout=4) as res:return json.load(res)
    wait(lambda:request("/v1/auth/info"))
    session=request("/v1/auth/login",{"username":"test","password":password})
    core=bins/"garlic-internal-network.exe"
    subprocess.run([core,"set-key","--key-stdin",origin],cwd=bins,env=env,input=session["token"],text=True,check=True,stdout=subprocess.DEVNULL)
    echo=stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0),Echo))
    threading.Thread(target=echo.serve_forever,daemon=True).start();stack.callback(echo.shutdown)
    cmd = [core,"trusttunnel","desktop"] if sys.argv[2]=="trust" else [core,"garlic-desktop","system","auto"]
    child=subprocess.Popen(cmd,cwd=bins,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding="utf-8")
    try:
        replies=queue.Queue()
        def status_reader():
            for line in child.stdout:
                try: state=json.loads(line)
                except (ValueError,TypeError):
                    print("adapter setup:",line.strip()[:180],flush=True);continue
                if isinstance(state,dict) and state.get("state")=="ready":
                    replies.put(state);return
            replies.put(None)
        threading.Thread(target=status_reader,daemon=True).start()
        reply=replies.get(timeout=60)
        if not reply:raise RuntimeError("Adapter failed during setup")
        assert reply["state"]=="ready"
        probe(echo.server_address[1])
    finally:
        child.stdin.close()
        try:child.wait(40)
        except subprocess.TimeoutExpired:child.kill();child.wait(10)
    assert child.returncode==0
    print("Adapter shut down cleanly")
