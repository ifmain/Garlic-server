"""Publish an encrypted snapshot through the backup on RU1, or restore its S3 object."""
import argparse
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


MAX_SIZE = 9 * 1024 * 1024
AGE_HEADER = b"age-encryption.org/v1\n"

# The lock spans the S3 operation too. Dropping the SSH channel releases it.
REMOTE = """
import fcntl, os, sys, tempfile
from pathlib import Path
mode, scope = sys.argv[1:]
os.umask(0o077)
root = Path.home() / 'garlic' / 'registry-backup'
root.mkdir(mode=0o700, exist_ok=True)
dest = root / scope
with (root / (scope + '.lock')).open('a+b') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    if mode == 'publish':
        length = int(sys.stdin.buffer.readline(16))
        if not 0 < length <= 9*1024*1024: raise ValueError('invalid length')
        blob = sys.stdin.buffer.read(length)
        if len(blob) != length or not blob.startswith(b'age-encryption.org/v1\\n'):
            raise ValueError('invalid ciphertext')
        with tempfile.NamedTemporaryFile(dir=root,delete=False) as out:
            tmp = Path(out.name)
            try:
                out.write(blob); out.flush(); os.fsync(out.fileno())
                os.replace(tmp,dest)
                fd = os.open(root,os.O_RDONLY)
                try: os.fsync(fd)
                finally: os.close(fd)
            finally: tmp.unlink(missing_ok=True)
    else:
        with dest.open('rb') as f: blob = f.read(9*1024*1024+1)
        if len(blob)>9*1024*1024 or not blob.startswith(b'age-encryption.org/v1\\n'):
            raise ValueError('invalid stored snapshot')
    sys.stdout.buffer.write(str(len(blob)).encode()+b'\\n'+blob)
    sys.stdout.buffer.flush()
    sys.stdin.buffer.readline(8)
"""


def synchronize(args):
    if not re.fullmatch(r"[a-f0-9]{32}", args.scope):
        raise ValueError("scope must be 32 lowercase hex digits")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", args.bucket):
        raise ValueError("invalid bucket name")
    if args.mode == "publish":
        if args.source is None:
            raise ValueError("publish requires an encrypted source")
        with args.source.open("rb") as file:
            blob = file.read(MAX_SIZE + 1)
        if len(blob) > MAX_SIZE or not blob.startswith(AGE_HEADER):
            raise ValueError("expected an age ciphertext")
    elif args.source is not None:
        raise ValueError("restore reads from the server backup")
    cmd = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
           "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
           "-i", str(args.identity), "--", args.host, shlex.join(["python3", "-c", REMOTE, args.mode, args.scope])]
    # OpenSSH receives binary data over pipes, without PowerShell text conversion.
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            if args.mode == "publish":
                proc.stdin.write(str(len(blob)).encode() + b"\n" + blob)
                proc.stdin.flush()
            length = proc.stdout.readline(16)
            if not length.endswith(b"\n") or not length.strip().isdigit():
                raise RuntimeError("backup server did not acknowledge a snapshot")
            length = int(length)
            if not 0 < length <= MAX_SIZE:
                raise RuntimeError("invalid snapshot length")
            stored = proc.stdout.read(length)
            if len(stored) != length or not stored.startswith(AGE_HEADER):
                raise RuntimeError("incomplete backup")
            if args.mode == "publish" and blob != stored:
                raise RuntimeError("backup verification failed")
            with tempfile.TemporaryDirectory() as folder:
                payload = Path(folder) / "snapshot.age"
                payload.write_bytes(stored)
                subprocess.run(["yc", "storage", "s3", "cp", str(payload),
                                f"s3://{args.bucket}/{args.scope}", "--quiet"],
                               check=True, timeout=120)
        finally:
            proc.stdin.close()
            proc.stdout.close()
        if proc.wait(timeout=15):
            raise RuntimeError("backup server failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["publish", "restore"])
    parser.add_argument("scope")
    parser.add_argument("source", type=Path, nargs="?")
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--identity", type=Path, required=True)
    synchronize(parser.parse_args())
