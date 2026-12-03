"""Run as PID 1 in disposable Linux mount, network and PID namespaces.
Example: unshare --mount --propagation private --net --pid --fork --mount-proc python3
openssh_reserve.py EXTRACTED_OPENSSH_ROOT REGISTRY_SSH. All test users and keys are temporary.
"""
import contextlib
import os
from pathlib import Path
import secrets
import shutil
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import threading
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def command(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=15, **kwargs)

def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def receive(sock, size):
    data = b""
    while len(data) < size:
        packet = sock.recv(size - len(data))
        if not packet:
            raise EOFError("connection closed")
        data += packet
    return data

def tunnel(port, destination):
    sock = socket.create_connection(("127.0.0.1", port), timeout=3)
    try:
        sock.sendall(b"\x05\x01\x00")
        assert receive(sock, 2) == b"\x05\x00"
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("192.0.2.9") + struct.pack("!H",destination))
        assert receive(sock, 10)[:2] == b"\x05\x00"
        return sock
    except BaseException:
        sock.close()
        raise

def echo(sock):
    data = secrets.token_bytes(128)
    sock.sendall(data)
    assert receive(sock, len(data)) == data

class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)

def run(package, registry):
    if os.getuid() or os.getpid() != 1 or [row.split(":")[0].strip() for row in Path("/proc/net/dev").read_text().splitlines()[2:]] != ["lo"]:
        raise RuntimeError("root in isolated PID and network namespaces required")
    if subprocess.check_output(["findmnt","-no","PROPAGATION","/"],text=True).strip() != "private":
        raise RuntimeError("private mount propagation required")
    command("mount","-t","tmpfs","-o","mode=755","tmpfs","/opt")
    work=Path("/opt/garlic-lab")
    work.mkdir(mode=0o755)
    command("ip","link","set","lo","up")
    command("ip","addr","add","192.0.2.9/32","dev","lo")
    user="garlic-ssh-managed-lab"
    passwd=Path("/etc/passwd").read_text()
    for i,name in enumerate((user,"sshd","_sshd"),42001):
        if not any(row.startswith(name+":") for row in passwd.splitlines()):
            passwd += f"{name}:x:{i}:65534:fixture:/nonexistent:/usr/sbin/nologin\n"
    (work/"passwd").write_text(passwd)
    command("mount","--bind",work/"passwd","/etc/passwd")
    # The account must be unlocked for public-key login. Password auth is disabled.
    (work/"shadow").write_text(Path("/etc/shadow").read_text()+f"{user}:NP:20000:0:99999:7:::\n")
    (work/"shadow").chmod(0o600)
    command("mount","--bind",work/"shadow","/etc/shadow")
    helpers=work/"server"; shutil.copytree(package/"usr/lib/openssh",helpers)
    libs=work/"lib"; libs.mkdir()
    for lib in package.glob("usr/lib/*/libwrap.so*"):
        shutil.copy2(lib,libs/lib.name,follow_symlinks=False)
    command("ldconfig","-X","-C",work/"cache",libs)
    command("mount","--bind",work/"cache","/etc/ld.so.cache")
    cli=work/"registry-ssh"; shutil.copy2(registry,cli)
    db=work/"registry.sqlite"
    schema=Path(__file__).resolve().parents[2]/"registry/src/schema.sql"
    device=secrets.token_bytes(32)
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:
        conn.executescript(schema.read_text())
        conn.execute("INSERT INTO subscriptions VALUES ('fixture','fixture',5)")
        conn.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at) VALUES (?,'fixture','phone',0)",(device,))
    key=Ed25519PrivateKey.generate()
    identity=work/"identity"
    identity.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
    identity.chmod(0o600)
    with contextlib.ExitStack() as stack:
        server=stack.enter_context(socketserver.ThreadingTCPServer(("192.0.2.9",0),Echo))
        server.daemon_threads=True
        threading.Thread(target=server.serve_forever,daemon=True).start()
        stack.callback(server.shutdown)
        target=server.server_address[1]
        command(cli,"set-targets",db,device.hex(),"east",f"192.0.2.9:{target}")
        command(cli,"assign",db,device.hex(),key.public_key().public_bytes_raw().hex(),"east")
        match=subprocess.check_output([cli,"sshd-match",db,"east",user,"nobody",cli],text=True)
        hostkey=work/"host"
        command("ssh-keygen","-q","-t","ed25519","-N","","-f",hostkey)
        port=available_port()
        config=work/"sshd.conf"
        config.write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {hostkey}\nUsePAM no\nPidFile {work}/pid\n"
                          f"SshdAuthPath {helpers}/sshd-auth\nSshdSessionPath {helpers}/sshd-session\n"+match)
        daemon=package/"usr/sbin/sshd"
        command(daemon,"-t","-f",config)
        effective=subprocess.check_output([daemon,"-T","-f",config,"-C",f"user={user},host=localhost,addr=127.0.0.1"],text=True)
        for setting in ("maxsessions 0","allowtcpforwarding local","permittty no","passwordauthentication no"):
            assert setting in effective.splitlines()
        log=stack.enter_context((work/"daemon.log").open("w+"))
        proc=subprocess.Popen([daemon,"-D","-e","-f",config],stderr=log)
        stack.callback(proc.wait,5);stack.callback(proc.terminate)
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except ConnectionRefusedError:
                time.sleep(.1)
        known=work/"known"
        known.write_text(f"[127.0.0.1]:{port} "+hostkey.with_suffix(".pub").read_text())
        ssh=["ssh","-F","/dev/null","-p",str(port),"-i",str(identity),"-o","IdentitiesOnly=yes","-o","BatchMode=yes",
             "-o","StrictHostKeyChecking=yes","-o",f"UserKnownHostsFile={known}"]
        dynamic=available_port()
        proxy=subprocess.Popen([*ssh,"-o","ExitOnForwardFailure=yes","-N","-D",f"127.0.0.1:{dynamic}",f"{user}@127.0.0.1"],stderr=log)
        stack.callback(proxy.wait,5);stack.callback(proxy.terminate)
        for _ in range(60):
            try:
                stream=tunnel(dynamic,target)
                break
            except ConnectionRefusedError:
                time.sleep(.1)
        else:
            raise RuntimeError((work/"daemon.log").read_text()[-2000:])
        with stream:
            echo(stream)
            shell=subprocess.run([*ssh,f"{user}@127.0.0.1","true"],capture_output=True,timeout=5)
            assert shell.returncode and b"failed" in shell.stderr.lower(),shell.stderr
            with socketserver.ThreadingTCPServer(("192.0.2.9",0),Echo) as other:
                other.daemon_threads = True
                threading.Thread(target=other.serve_forever,daemon=True).start()
                try:
                    other_port=other.server_address[1]
                    with socket.create_connection(other.server_address,timeout=2) as direct:
                        echo(direct)
                    try:
                        denied=tunnel(dynamic,other_port)
                    except (EOFError,ConnectionResetError):
                        pass
                    else:
                        denied.close()
                        raise AssertionError("unapproved port accepted by OpenSSH")
                finally:
                    other.shutdown()
            echo(stream)
        command(cli,"revoke",db,device.hex(),"east")
        revoked=subprocess.run([*ssh,"-T",f"{user}@127.0.0.1","true"],capture_output=True,timeout=5)
        assert revoked.returncode and b"Permission denied (publickey)" in revoked.stderr,revoked.stderr
        print("PASS reachable unapproved port denied and revoked SSH key rejected at next login.")
        print("PASS OpenSSH dynamic SOCKS5 transferred two 128-byte nonces; command session denied, tunnel remained usable.")

if __name__=="__main__":
    run(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve(strict=True))
