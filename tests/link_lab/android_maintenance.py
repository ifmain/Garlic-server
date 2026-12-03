"""Verify Android TrustTunnel maintenance routing on the disposable garliclab AVD."""
import argparse
import contextlib
import http.server
import json
import io
import pathlib
import secrets
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
import urllib.error

from run import Echo, Phone, start_exit
from PIL import Image


class FixtureServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


def observe_tls(port, requests):
    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.create_connection(("127.0.0.1", port), timeout=10) as upstream:
                # Read only the first TLS record to count the node actually dialled.
                with self.request.makefile("rb", buffering=0) as source:
                    def exact(n):
                        data = bytearray()
                        while len(data) < n:
                            chunk = source.read(n - len(data))
                            if not chunk:
                                raise EOFError
                            data.extend(chunk)
                        return bytes(data)
                    header = exact(5)
                    hello = exact(int.from_bytes(header[3:], "big"))
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.set_servername_callback(lambda sock, name, ctx: requests.append(name))
                incoming = ssl.MemoryBIO()
                handshaker = ctx.wrap_bio(incoming, ssl.MemoryBIO(), server_side=True)
                incoming.write(header + hello)
                with contextlib.suppress(ssl.SSLError):
                    handshaker.do_handshake()
                upstream.sendall(header + hello)
                upstream.settimeout(None)
                def copy(src, dst):
                    with contextlib.suppress(OSError):
                        while data := src.recv(65536):
                            dst.sendall(data)
                    with contextlib.suppress(OSError):
                        dst.shutdown(socket.SHUT_WR)
                worker = threading.Thread(target=copy, args=(self.request, upstream), daemon=True)
                worker.start()
                copy(upstream, self.request)
    return FixtureServer(("127.0.0.1", 0), Relay)


def verify(adb, serial, bins):
    package = "ru.ifmain.garlic"
    base = [adb, "-s", serial]
    def cmd(*args):
        return subprocess.check_output([*base, *map(str, args)], timeout=30).decode().strip()
    if "garliclab" not in cmd("emu", "avd", "name").splitlines():
        raise ValueError("This test requires the disposable garliclab AVD")
    cmd("root")
    cmd("wait-for-device")
    if "480x800" not in cmd("shell", "wm", "size"):
        raise ValueError("Expected 480x800 test display")
    def shell(*args):
        return cmd("shell", *args)
    folder = "/data/user/0/" + package + "/files"
    uid = shell("stat", "-c", "%u", "/data/user/0/" + package)
    assert uid.isdecimal()
    hosts = ["s1.cs2u.ru", "s2.cs2u.ru"]
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        work = pathlib.Path(tmp) / "exit"
        port, token, api = start_exit(work, bins, stack, dns_names=["localhost", *hosts])
        echo = stack.enter_context(FixtureServer(("127.0.0.1", 0), Echo))
        traffic = []
        relay = stack.enter_context(observe_tls(port, traffic))
        control_requests = []
        class Control(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                auth_header = self.headers.get("Authorization", "").removeprefix("Bearer ")
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length)) if length else None
                try:
                    reply = json.dumps(api(self.path, body, auth_header)).encode()
                    status = 200
                except urllib.error.HTTPError as error:
                    reply, status = error.read(), error.code
                control_requests.append((self.path, status))
                self.send_response(status)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)
            do_POST = do_GET
        control = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1",0), Control))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(work/"cert.pem", work/"key.pem")
        tls.set_servername_callback(lambda sock, name, ctx: control_requests.append(("tls", name)))
        control.socket = tls.wrap_socket(control.socket, server_side=True)
        for server in (echo, relay, control):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        shell("am", "force-stop", package)
        hosts_file = "/data/local/tmp/garlic-hosts-" + uuid.uuid4().hex
        local_hosts = work / "hosts"
        local_hosts.write_bytes((shell("cat", "/system/etc/hosts") + "\n" +
                                "".join(f"127.0.0.1 {host}\n" for host in hosts)).encode("ascii"))
        cmd("push", local_hosts, hosts_file)
        stack.callback(shell, "rm", "-f", hosts_file)
        shell("chmod", "644", hosts_file)
        label = shell("ls","-Z","/system/etc/hosts").split()[0]
        shell("chcon",label,hosts_file)
        for service in ("zygote64","netd"):
            pid = shell("pidof",service).split()[0]
            assert pid.isdecimal()
            namespace = ["nsenter","-t",pid,"-m","--"]
            if hosts[0] not in shell(*namespace, "cat","/system/etc/hosts"):
                shell(*namespace,"mount","--bind",hosts_file,"/system/etc/hosts")
                stack.callback(shell,*namespace,"umount","/system/etc/hosts")
        # Fail closed outside loopback, including IPv6, for the client UID only.
        for table, network in [("iptables","127.0.0.0/8"), ("ip6tables","::1/128")]:
            rule = ["OUTPUT", "-m", "owner", "--uid-owner", uid, "!", "-d", network, "-p", "tcp", "-j", "REJECT"]
            shell(table, "-I", *rule)
            stack.callback(shell, table, "-D", *rule)
        for local, target in [(8443,control.server_address[1]), (9445,relay.server_address[1])]:
            cmd("reverse", "--no-rebind", f"tcp:{local}", f"tcp:{target}")
            stack.callback(cmd, "reverse", "--remove", f"tcp:{local}")
            rule = ["OUTPUT","-m","owner","--uid-owner",uid,"-p","tcp","--dport",str(local),
                    "-j","DNAT","--to-destination",f"127.0.0.1:{local}"]
            shell("iptables","-t","nat","-I",*rule)
            stack.callback(shell,"iptables","-t","nat","-D",*rule)
        stack.callback(shell, "am", "force-stop", package)
        shell("mkdir", "-p", folder + "/garlic")
        def install(data, path):
            local = work / "fixture-input"
            local.write_bytes(data)
            cmd("push", local, folder + "/" + path)
            shell("chown", uid + ":" + uid, folder + "/" + path)
        def save(obj, path):
            install(json.dumps(obj).encode(), path)
        install((work / "ca.pem").read_bytes(), "registry-ca.pem")
        install(b"trust", "route-protocol")
        save({"version":1,"entries":{f"https://{host}:8443":{"token":token,"expires_at":int(time.time())+600}
                                      for host in hosts}}, "garlic/client.sessions.json")
        save({"device_id":str(uuid.uuid4()),"generation":0,"token":"","expires_at":0}, "garlic/client.device.json")
        save({}, "garlic/client.device-origins.json")
        shell("chown", "-R", uid + ":" + uid, folder)
        app_context = shell("ls", "-Zd", "/data/user/0/" + package).split()[0]
        shell("chcon", "-R", app_context, folder)
        auth = bins / ("garlic-auth.exe" if (bins / "garlic-auth.exe").exists() else "garlic-auth")
        password = secrets.token_urlsafe(24)
        subprocess.run([auth,"users","add",work/"users.json","owner","--password-stdin"],
                       input=password, text=True, check=True, stdout=subprocess.DEVNULL)
        subprocess.run([auth,"users","role",work/"users.json","owner","admin"], check=True, stdout=subprocess.DEVNULL)
        admin = api("/v1/auth/login", {"username":"owner","password":password})["token"]
        phone = object.__new__(Phone)
        phone.base, phone.pkg = base, package
        def tap_action():
            for _ in range(25):
                shot = subprocess.check_output([*base,"exec-out","screencap","-p"])
                img = Image.open(io.BytesIO(shot)).convert("RGB")
                rows = [y for y in range(160,520) if all(max(img.getpixel((x,y)))<85 for x in (100,360))]
                if rows:
                    shell("input","tap","225",str(rows[len(rows)//2]))
                    return
                time.sleep(.2)
            raise RuntimeError("VPN action unavailable")
        shell("rm","-f",folder+"/node-maintenance.json")
        for offline, login, expected in [
            (False, hosts[0],hosts[0]), (True,hosts[0],hosts[1]), (True,hosts[1],hosts[1]),
            (False,hosts[1],hosts[1]), (False,hosts[0],hosts[0]),
        ]:
            shell("am", "force-stop", package)
            api("/v1/infra/maintenance", {"node":"s1","enabled":offline}, admin)
            view = api("/v1/subscription/me", token=token)
            assert ("s1" in view["maintenance_nodes"]) == offline
            start = len(traffic)
            shell("am","start","-W","-n",package+"/org.garlic.mobile.GarlicActivity")
            for _ in range(40):
                time.sleep(.25)
                raw = shell("cat "+folder+"/node-maintenance.json 2>/dev/null || true")
                if (raw and json.loads(raw) == view["maintenance_nodes"]
                        and ("/v1/subscription/me",200) in control_requests):
                    break
            else:
                raise RuntimeError(f"Client did not receive current node status, TLS attempts {control_requests}")
            time.sleep(2)
            tap_action()
            time.sleep(1)
            if any("com.android.vpndialogs" in row for row in shell("dumpsys","activity","activities").splitlines()
                   if "mResumedActivity" in row):
                shell("input","tap","400","511")
            time.sleep(3)
            ms = phone.probe(echo.server_address[1])
            attempts = traffic[start:]
            print(json.dumps({"maintenance":offline,"tunnel_dials":attempts,"echo_ms":ms,"api":control_requests}), flush=True)
            control_hosts = [value for kind, value in control_requests if kind == "tls"]
            assert control_hosts[0] == login
            if offline and login == hosts[1]:
                assert set(control_hosts) == {hosts[1]}
            assert ms is not None and attempts and set(attempts) == {expected}
            shell("am","start","-W","-n",package+"/org.garlic.mobile.GarlicActivity")
            time.sleep(.5)
            tap_action()
            for _ in range(40):
                if ("/v1/auth/device/release",200) in control_requests:
                    break
                time.sleep(.2)
            else:
                raise RuntimeError("Disconnect did not release this device's lease")
            control_requests.clear()


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("--adb", required=True)
    args.add_argument("--serial", required=True)
    args.add_argument("--bins", type=pathlib.Path, required=True)
    options = args.parse_args()
    verify(options.adb, options.serial, options.bins.resolve())
