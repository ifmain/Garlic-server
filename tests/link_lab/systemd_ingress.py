"""Exercise both packaged socket routes with real user systemd and loopback Garlic exits."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import uuid
from urllib.request import build_opener, HTTPSHandler, ProxyHandler

from run import Echo, free_port, start_exit

DEPLOY = Path(__file__).resolve().parents[2] / "deploy/linux"
sys.path.insert(0, str(DEPLOY))
from local_trial_proof import authenticated_echo


def run(bins, client, work):
    prefix = "garlic-qa-" + uuid.uuid4().hex
    unit_dir = Path(os.environ["XDG_RUNTIME_DIR"]) / "systemd/user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    def system(*args):
        subprocess.run(["systemctl", "--user", *args], check=True, timeout=15)

    with contextlib.ExitStack() as stack:
        stack.callback(system, "daemon-reload")
        def install(name, text):
            path = unit_dir / name
            with path.open("x") as handle:
                handle.write(text)
            stack.callback(path.unlink)
        template = (DEPLOY/"garlic-trust-forward@.service").read_text()
        install(prefix+"@.service", template.replace("s1.cs2u.ru:%i", "127.0.0.1:%i"))
        ports = {}
        stops = []
        runtime = {}
        # Separate exit states and CA roots detect an accidental interchange of the two ports.
        for route, expected_local, expected_remote in (("data",9445,9445), ("control",9446,8443)):
            node = work/route
            target, token, request = start_exit(node,bins,stack)
            runtime[route] = node,token,request
            ports[route] = front = free_port()
            unit = prefix+"-"+route+".socket"
            source = (DEPLOY/f"garlic-trust-{route}.socket").read_text()
            binding = f"ListenStream=0.0.0.0:{expected_local}"
            linkage = f"Service=garlic-trust-forward@{expected_remote}.service"
            assert binding in source and linkage in source
            install(unit, source.replace(binding,f"ListenStream=127.0.0.1:{front}")
                                .replace(linkage,f"Service={prefix}@{target}.service"))
            stops.extend([unit, f"{prefix}@{target}.service"])
        system("daemon-reload")
        stack.callback(system,"stop",*stops)
        system("start",stops[0],stops[2])
        ctrl,_,_ = runtime["control"]
        opener = build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=str(ctrl/"ca.pem"))))
        with opener.open(f"https://127.0.0.1:{ports['control']}/v1/auth/info",timeout=8) as response:
            assert response.status == 200 and isinstance(json.load(response),dict)
        data,token,request = runtime["data"]
        lease = request("/v1/auth/device/claim",{"device_id":str(uuid.uuid4())},token)["token"]
        echo = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0),Echo))
        threading.Thread(target=echo.serve_forever,daemon=True).start()
        stack.callback(echo.shutdown)
        assert authenticated_echo(client,data/"ca.pem",f"https://127.0.0.1:{ports['data']}",
                                  echo.server_address[1],dict(username=lease,password=token))
        print("PASS: verified TLS control response and authenticated TrustTunnel echo across separate systemd socket routes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-bins",type=Path,required=True)
    parser.add_argument("--client",type=Path,required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="garlic-ingress-") as work:
        run(args.server_bins.resolve(strict=True),args.client.resolve(strict=True),Path(work))
