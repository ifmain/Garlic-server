"""Garlic two-hop fault lab. All services bind loopback. The phone is a disposable 480x800 AVD."""
import argparse, asyncio, contextlib, json, os, random, secrets, socket, socketserver, ssl
import sqlite3, subprocess, sys, tempfile, threading, time, uuid
from pathlib import Path
from urllib.request import build_opener,Request,ProxyHandler,HTTPSHandler
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from windows_module_reload import certificates, Echo, free_port, wait
from link import Link

def origin(port): return f"https://127.0.0.1:{port}"

def executable(bins, name):
    return bins / (name + ".exe" if os.name == "nt" else name)

def start_exit(work,bins,stack,dns_names=("localhost",), *, start_server=subprocess.Popen, request_timeout=5):
    work.mkdir()
    certificates(work,dns_names=dns_names)
    port=free_port()
    env=dict(os.environ,GARLIC_STORAGE_BIND=f"127.0.0.1:{port}",GARLIC_PUBLIC_URL=origin(port),
        GARLIC_CA_CERT=str(work/"ca.pem"),GARLIC_TLS_CERT=str(work/"cert.pem"),GARLIC_TLS_KEY=str(work/"key.pem"),
        GARLIC_NODE_LABEL="lab",GARLIC_NODE_IDENTITY_FILE=str(work/"identity.json"),GARLIC_STORAGE_STATE_FILE=str(work/"state.json"),GARLIC_AUTH_FILE=str(work/"users.json"),
        GARLIC_INFRA_KEYS_FILE=str(work/"keys.json"),GARLIC_DIRECT_ONLY="1",GARLIC_DEV_MODE="1",GARLIC_DEV_ALLOW_PRIVATE_PROXY_TARGETS="1",GARLIC_REQUIRE_DEVICE_LEASE="1")
    setup_registry = "GARLIC_SUBSCRIPTION_DB" not in env
    if setup_registry:
        env["GARLIC_SUBSCRIPTION_DB"] = str(work/"subscriptions.sqlite")
    def cli(*args,secret=None):
        subprocess.run([executable(bins,"garlic-auth"),*args],cwd=work,env=env,input=secret,text=True,stdout=subprocess.DEVNULL,check=True)
    password=secrets.token_urlsafe(24)
    cli("keys","init",work/"keys.json","lab")
    cli("identity","challenge",work/"identity.json",work/"keys.json","lab")
    cli("users","init",work/"users.json")
    cli("users","add",work/"users.json","lab","--password-stdin",secret=password)
    proc=start_server([executable(bins,"garlic-server"),"--role","exit"],env=env,cwd=work)
    stack.callback(proc.wait,10);stack.callback(proc.terminate)
    http=build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=work/"ca.pem")))
    def request(path,body=None,token=None):
        headers={"Content-Type":"application/json"}
        if token:headers["Authorization"]="Bearer "+token
        with http.open(Request(origin(port)+path, data=None if body is None else json.dumps(body).encode(),headers=headers),timeout=request_timeout) as res:return json.load(res)
    wait(lambda:request("/v1/auth/info"))
    session=request("/v1/auth/login",{"username":"lab","password":password})["token"]
    if setup_registry:
        principal = request("/v1/auth/me", token=session)["principal"]
        scope = str(uuid.uuid4())
        with contextlib.closing(sqlite3.connect(env["GARLIC_SUBSCRIPTION_DB"])) as db, db:
            db.executescript((Path(__file__).resolve().parents[2]/"registry/src/schema.sql").read_text())
            db.execute("INSERT INTO subscriptions VALUES(?, 'lab', 5)", (scope,))
            db.execute("INSERT INTO account_aliases VALUES(?, ?, 'lab')", (principal["user_id"], scope))
    return port,session,request

def pc_probe(proxy,echo):
    start=time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1",proxy),2.5) as sock:
            sock.settimeout(2.5)
            sock.sendall(f"CONNECT localhost:{echo} HTTP/1.1\r\nHost: localhost:{echo}\r\n\r\n".encode())
            with sock.makefile("rb") as stream:
                if not stream.readline(2048).startswith(b"HTTP/1.1 200"):return None
                while line:=stream.readline(2048):
                    if line==b"\r\n":break
                data=secrets.token_bytes(8192);sock.sendall(data)
                if stream.read(len(data))!=data:return None
            return round((time.monotonic()-start)*1000)
    except OSError:return None

class Phone:
    pkg="ru.ifmain.garlic.demo"
    def __init__(self,adb,serial,package):
        if package not in ("ru.ifmain.garlic.demo","ru.ifmain.garlic.preview"):raise ValueError("use an isolated test package")
        self.pkg=package
        if not serial.startswith("emulator-"):raise ValueError("use a disposable emulator")
        self.base=[str(adb),"-s",serial]
    def adb(self,*args,check=True):
        return subprocess.run([*self.base,*map(str,args)],capture_output=True,check=check,timeout=20).stdout.decode(errors="replace").strip()
    def prepare(self,port,work,token):
        if "480x800" not in self.adb("shell","wm","size"):raise RuntimeError("expected 480x800 test AVD")
        self.adb("root");self.adb("wait-for-device")
        self.adb("shell","am","force-stop",self.pkg)
        self.adb("shell","input","keyevent","82")
        self.adb("reverse","tcp:9445",f"tcp:{port}")
        directory="/data/user/0/"+self.pkg
        uid=self.adb("shell","stat","-c","%u",directory)
        if not uid.isdecimal():raise RuntimeError("install the candidate APK first")
        folder=directory+"/files"
        self.adb("shell","mkdir","-p",folder+"/garlic")
        path=work/"qa-session.json"
        path.write_text(json.dumps({"version":1,"entries":{origin(9445):{"token":token,"expires_at":int(time.time())+3600}}}))
        self.adb("push",path,folder+"/garlic/client.sessions.json")
        self.adb("push",work/"ca.pem",folder+"/registry-ca.pem")
        self.adb("shell","chown","-R",uid+":"+uid,folder);self.adb("shell","restorecon","-RF",folder)
        self.adb("shell","am","start","-n",self.pkg+"/org.garlic.mobile.GarlicActivity")
        time.sleep(2)
        for x,y in [(230,295),(95,302),(65,762),(230,295)]:
            self.adb("shell","input","tap",x,y);time.sleep(.65)
        if "com.android.vpndialogs" in self.adb("shell","dumpsys","window","windows"):
            self.adb("shell","input","tap",399,512)
        time.sleep(1)
    def probe(self,echo):
        trial=uuid.uuid4().hex[:12]
        self.adb("shell","am","start","-n","lab.garlic.tunprobe/.Probe","--ei","port",echo,"--es","trial",trial)
        end=time.monotonic()+9
        while time.monotonic()<end:
            for row in reversed(self.adb("logcat","-d","-t","1500","-s","GarlicTunnelTest:I").splitlines()):
                if trial+" OK " in row:return int(row.rsplit(" ",1)[1])
                if trial+" ERROR " in row:
                    print("Phone probe failed: "+row.split(trial+" ERROR ",1)[1],flush=True)
                    return None
            time.sleep(.15)
        return None

async def run(args):
    with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
        root=Path(temp);bins=args.bins.resolve()
        exits=await asyncio.gather(*(asyncio.to_thread(start_exit,root/name,bins,stack) for name in ("pc","phone")))
        class EchoServer(socketserver.ThreadingTCPServer):
            daemon_threads = True
        echo=stack.enter_context(EchoServer(("127.0.0.1",0),Echo))
        threading.Thread(target=echo.serve_forever,daemon=True).start();stack.callback(echo.shutdown)
        echoport=echo.server_address[1]
        links={}; front={}
        for i,name in enumerate(("pc","phone")):
            target=exits[i][0]
            for j,label in enumerate(("transit","ru","access")):
                link=Link(f"{name}.{label}",target,args.seed+3*i+j)
                links[link.name]=link
                target=await link.open()
            front[name]=target
        try:
            upport,token,request=exits[0]
            lease=await asyncio.to_thread(request,"/v1/auth/device/claim",{"device_id":str(uuid.uuid4())},token)
            local=free_port()
            proc=subprocess.Popen([bins/"garlic-internal-network.exe","trusttunnel","proxy",origin(front["pc"]),"--bind",f"127.0.0.1:{local}","--credentials-stdin"],
                stdin=subprocess.PIPE,env=dict(os.environ,GARLIC_TRUSTTUNNEL_CA_CERT=str(root/"pc/ca.pem")))
            stack.callback(proc.wait,10);stack.callback(proc.terminate)
            proc.stdin.write(json.dumps({"username":lease["token"],"password":token}).encode());proc.stdin.close()
            phone=Phone(args.adb,args.serial,args.package)
            stack.callback(phone.adb,"reverse","--remove","tcp:9445",check=False)
            stack.callback(phone.adb,"shell","am","force-stop",phone.pkg,check=False)
            await asyncio.to_thread(phone.prepare,front["phone"],root/"phone",exits[1][1])
            rows=[]
            async def sample(case):
                await asyncio.to_thread(request,"/v1/auth/device/renew",{"token":lease["token"]},token)
                vals=await asyncio.gather(asyncio.to_thread(pc_probe,local,echoport),asyncio.to_thread(phone.probe,echoport))
                row={"case":case,"ms":dict(zip(("pc","phone"),vals))}
                rows.append(row);print(json.dumps(row),flush=True)
                return vals
            baseline=await sample("baseline")
            if None in baseline or args.startup_only:
                report={"seed":args.seed,"bytes_per_success":8192,"samples":rows,
                        "forwarded_bytes":{name:link.bytes for name,link in links.items()}}
                args.report.write_text(json.dumps(report,indent=2))
                if None in baseline:raise RuntimeError("baseline failed before fault injection")
                if not all(report["forwarded_bytes"].values()):
                    raise RuntimeError("one of the two devices bypassed a lab hop")
                return
            for name in ("pc","phone"):
                links[name+".access"].delay=(.035,.075)
                links[name+".transit"].delay=(.055,.095)
            for _ in range(3):await sample("delay_jitter")
            for link in links.values():link.delay=(0,0)
            rng=random.Random(args.seed)
            selected=rng.choice(("pc","phone")); other="phone" if selected=="pc" else "pc"
            selected_link=links[selected+".access"]
            selected_link.stall_until=asyncio.get_running_loop().time()+4.5
            await sample("access_stall_"+selected)
            await asyncio.sleep(max(0,selected_link.stall_until-asyncio.get_running_loop().time()))
            await sample("access_restored")
            damaged=links[other+".transit"]
            failures = damaged.sever(1,3)
            if not failures:raise RuntimeError("no established channel to reset")
            await sample("transit_reset_"+other)
            await asyncio.sleep(max(0,damaged.block_until-asyncio.get_running_loop().time()))
            restored=time.monotonic()
            for _ in range(5):
                recovered=await sample("transit_restored")
                if None not in recovered:break
            report={"seed":args.seed,"bytes_per_success":8192,"samples":rows,
                    "recovery_observed_after_ms":round((time.monotonic()-restored)*1000) if None not in recovered else None,
                    "links":{k:{"accepted":v.accepted,"forced_resets":v.dropped,"forwarded_bytes":v.bytes} for k,v in links.items()}}
            if not all(v.bytes for v in links.values()):
                raise RuntimeError("one of the two devices bypassed a lab hop")
            args.report.write_text(json.dumps(report,indent=2))
            if None in recovered:raise RuntimeError("traffic did not recover")
        finally:
            for link in links.values():await link.close()

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--startup-only",action="store_true",help="verify the first round trip on both clients without fault injection")
    p.add_argument("--bins",type=Path,required=True);p.add_argument("--adb",type=Path,required=True)
    p.add_argument("--package",default="ru.ifmain.garlic.demo");p.add_argument("--serial",required=True);p.add_argument("--seed",type=int,default=142);p.add_argument("--report",type=Path,required=True)
    asyncio.run(run(p.parse_args()))
