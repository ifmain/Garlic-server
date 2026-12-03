"""Verify the downloadable Windows core using an authenticated loopback exit."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading
import uuid
import zipfile

from run import Echo, free_port, origin, pc_probe, start_exit, wait


def verify(archive, bins):
    files = ["Garlic.exe", "GarlicManager.exe", "garlic-internal-network.exe",
             "garlic-snapshot-reader.exe", "wintun.dll"]
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as cleanup:
        root = Path(tmp)
        with zipfile.ZipFile(archive) as package:
            assert package.testzip() is None
            for name in files:
                (root/name).write_bytes(package.read("Garlic/"+name))
        core = root/"garlic-internal-network.exe"
        version = json.loads(subprocess.check_output([core, "version"]))
        assert version["architecture"] == "x86_64" and version["alpha_profiles"]
        port, token, api = start_exit(root/"exit", bins, cleanup)
        lease = api("/v1/auth/device/claim", {"device_id":str(uuid.uuid4())}, token)
        echo = cleanup.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0), Echo))
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        cleanup.callback(echo.shutdown)
        proxy = free_port()
        process = subprocess.Popen([core,"trusttunnel","proxy",origin(port),"--bind",f"127.0.0.1:{proxy}",
                                    "--credentials-stdin"], stdin=subprocess.PIPE, cwd=root,
                                   env=dict(os.environ,GARLIC_TRUSTTUNNEL_CA_CERT=str(root/"exit"/"ca.pem")))
        cleanup.callback(process.wait, 10)
        cleanup.callback(process.terminate)
        with process.stdin as request:
            request.write(json.dumps({"username":lease["token"],"password":token}).encode())
        wait(lambda: pc_probe(proxy, echo.server_address[1]) is not None)
        return {"archive":archive.name,"sha256":hashlib.sha256(archive.read_bytes()).hexdigest(),
                "core":version,"required_files":files,"echo_bytes":8192}


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("archive", type=Path)
    args.add_argument("bins", type=Path)
    args.add_argument("report", type=Path)
    options = args.parse_args()
    result = verify(options.archive, options.bins.resolve())
    options.report.write_text(json.dumps(result, indent=2))
    print(json.dumps(result))
