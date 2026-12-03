"""Verify mutual TLS between two Stunnel processes with a loopback-only echo service."""
import argparse
import contextlib
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import tempfile
import threading
import time


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while chunk := self.request.recv(8192):
            self.request.sendall(chunk)


def main(binary, templates):
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        root = Path(work)
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True)

        openssl("req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", "ca.key",
                "-out", "ca.crt", "-subj", "/CN=Garlic lab CA", "-days", "1")
        for name in ("entry", "exit"):
            openssl("req", "-nodes", "-newkey", "rsa:2048", "-keyout", name+".key",
                    "-out", name+".csr", "-subj", "/CN="+name)
            (root/"ext").write_text("subjectAltName=DNS:"+name+"\n")
            openssl("x509", "-req", "-in", name+".csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                    "-CAcreateserial", "-out", name+".crt", "-days", "1", "-extfile", "ext")
        echo = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo))
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        stack.callback(echo.shutdown)
        target = echo.server_address[1]
        for name, peer in (("exit", "entry"), ("entry", "exit")):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            config = root/(name+".conf")
            example = templates / f"stunnel-{name}.conf.example"
            content = example.read_text()
            replacements = {"LISTEN_ADDRESS":f"127.0.0.1:{port}", "DESTINATION":f"127.0.0.1:{target}",
                            "CERTIFICATE":str(root/f"{name}.crt"), "PRIVATE_KEY":str(root/f"{name}.key"),
                            "TRUSTED_CA":str(root/"ca.crt"), "PEER_DNS_NAME":peer}
            for setting, value in replacements.items():
                content = content.replace(f"@{setting}@", value)
            config.write_text(content)
            proc = subprocess.Popen([binary, config], stderr=stack.enter_context((root/(name+".log")).open("w")))
            stack.callback(proc.wait, 5)
            stack.callback(proc.terminate)
            target = port
            for attempt in range(60):
                if proc.poll() is not None:
                    raise RuntimeError((root/(name+".log")).read_text())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.2):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError("Stunnel listener unavailable")
        payload = secrets.token_bytes(32768)
        with socket.create_connection(("127.0.0.1", target), timeout=5) as sock:
            sock.sendall(payload)
            with sock.makefile("rb") as stream:
                assert stream.read(len(payload)) == payload
        print("PASS 32768 bytes echoed via two mutually authenticated Stunnel peers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--templates", type=Path,
                        default=Path(__file__).resolve().parents[2] / "deploy/linux",
                        help="Directory containing the installed or source configuration templates")
    args = parser.parse_args()
    main(args.binary, args.templates)
