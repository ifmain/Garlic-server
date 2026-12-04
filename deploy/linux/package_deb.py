"""Pack release-built, static x86-64 Linux binaries and record their provenance."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TARGET = "x86_64-unknown-linux-musl"
BINARIES = ("garlic-server", "garlic-auth", "registry-snapshot")


def deb_version(value):
    # No epochs: the string is also used directly in the output filename.
    if not re.fullmatch(r"[0-9][0-9A-Za-z.+~-]{0,127}", value) or value.endswith("-"):
        raise argparse.ArgumentTypeError("expected an epoch-free Debian version, e.g. 0.9.24-1")
    return value


def full_revision(value):
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", value):
        raise argparse.ArgumentTypeError("expected a full lowercase Git commit ID")
    return value


def git(root, *args):
    return subprocess.check_output(
        ["git", "--no-optional-locks", "-C", str(root), *args],
        stderr=subprocess.PIPE,
        timeout=30,
    )


def require_release_checkout(root, revision):
    if git(root, "rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip() != revision:
        raise ValueError("the supplied revision does not match the current checkout")
    if git(root, "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none"):
        raise ValueError("release packaging requires a clean checkout, including untracked files")


def static_amd64_elf(content):
    # Validate that this is a loadable x86-64 Linux ELF with no interpreter
    # or dynamic library dependency. Headers do not prove compiler provenance.
    if len(content) < 64 or content[:7] != b"\x7fELF\x02\x01\x01":
        return False
    kind, machine, version = struct.unpack_from("<HHI", content, 16)
    phoff = struct.unpack_from("<Q", content, 32)[0]
    ehsize, phentsize, phnum = struct.unpack_from("<HHH", content, 52)
    if (
        kind not in (2, 3) or machine != 62 or version != 1
        or ehsize != 64 or phentsize != 56 or not 1 <= phnum < 65535
        or phoff < ehsize or phoff + phentsize * phnum > len(content)
    ):
        return False
    executable_load = False
    for i in range(phnum):
        ptype, flags, offset, _, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", content, phoff + i * phentsize
        )
        if ptype in (1, 2) and (filesz > memsz or offset + filesz > len(content)):
            return False
        if ptype == 1 and flags & 1 and filesz:
            executable_load = True
        if ptype == 3:  # PT_INTERP
            return False
        if ptype == 2:  # PT_DYNAMIC: allow dependency-free static PIE.
            if filesz % 16:
                return False
            for pos in range(offset, offset + filesz, 16):
                tag = struct.unpack_from("<q", content, pos)[0]
                if tag == 0:  # DT_NULL
                    break
                if tag == 1:  # DT_NEEDED
                    return False
            else:
                return False
    return executable_load


def archive(entries):
    data = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=data, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.GNU_FORMAT) as tar:
            directories = {parent for name, _, _ in entries for parent in PurePosixPath(name).parents}
            for directory in sorted(directories - {PurePosixPath(".")}):
                info = tarfile.TarInfo("./" + str(directory))
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.uname = info.gname = "root"
                tar.addfile(info)
            for name, content, mode in entries:
                info = tarfile.TarInfo("./" + name)
                info.size = len(content)
                info.mode = mode
                info.uname = info.gname = "root"
                tar.addfile(info, io.BytesIO(content))
    return data.getvalue()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def package(binaries, version, revision, root):
    require_release_checkout(root, revision)
    entries, inputs = [], {}
    for name in BINARIES:
        content = (binaries / name).read_bytes()
        if not static_amd64_elf(content):
            raise ValueError(f"{name} is not a statically linked x86-64 Linux ELF executable")
        inputs[name] = sha256(content)
        entries.append(("usr/bin/" + name, content, 0o755))
    for role in ("entry", "exit", "trusttunnel"):
        unit, example = f"garlic-{role}.service", role + ".env.example"
        entries.append(("usr/lib/systemd/user/" + unit,
                        git(root, "show", f"{revision}:deploy/linux/{unit}"), 0o644))
        entries.append(("usr/share/doc/garlic-server/examples/" + example,
                        git(root, "show", f"{revision}:deploy/linux/{example}"), 0o644))
    for directory, names in (
        ("usr/lib/systemd/user", ("garlic-stunnel@.service", "garlic-trust-forward@.service",
                                  "garlic-trust-control.socket", "garlic-trust-data.socket")),
        ("usr/share/doc/garlic-server/examples", ("stunnel-entry.conf.example", "stunnel-exit.conf.example")),
    ):
        for name in names:
            entries.append((f"{directory}/{name}", git(root, "show", f"{revision}:deploy/linux/{name}"), 0o644))
    for suffix in ("service", "timer"):
        unit = f"garlic-registry-sync.{suffix}"
        entries.append((f"usr/lib/systemd/user/{unit}",
                        git(root, "show", f"{revision}:registry/tools/{unit}"), 0o644))
    entries.append(("usr/share/garlic-server/authority/sync_authority.py",
                    git(root, "show", f"{revision}:registry/tools/sync_authority.py"), 0o644))
    provenance = {
        "schema": 1,
        "package": "garlic-server",
        "version": version,
        "architecture": "amd64",
        "build_target": TARGET,
        "source_revision": revision,
        "input_sha256": inputs,
    }
    provenance_bytes = (json.dumps(provenance, indent=2, sort_keys=True) + "\n").encode("utf-8")
    entries.append(("usr/share/doc/garlic-server/build-provenance.json", provenance_bytes, 0o644))
    # Minimal Debian images may exclude all documentation. Keep operational
    # inputs available there and preserve the original paths on full installs.
    entries += [(name.replace("usr/share/doc/", "usr/share/", 1), content, mode)
                for name, content, mode in entries if name.startswith("usr/share/doc/garlic-server/")]
    control = (f"Package: garlic-server\nVersion: {version}\nArchitecture: amd64\n"
               "Maintainer: Garlic <222815311+ifmain@users.noreply.github.com>\n"
               "Depends: stunnel4\nSuggests: python3, python3-boto3\n"
               "Section: net\nPriority: optional\nDescription: Garlic server and account administration tools\n")
    data = io.BytesIO()
    data.write(b"!<arch>\n")
    for name, payload in (
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", archive([("control", control.encode(), 0o644)])),
        ("data.tar.gz", archive(entries)),
    ):
        data.write(f"{name+'/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(payload):<10}\x60\n".encode("ascii"))
        data.write(payload)
        if len(payload) % 2:
            data.write(b"\n")
    artifact = data.getvalue()
    manifest = {
        **provenance,
        "artifact": {
            "file": f"garlic-server_{version}_amd64.deb",
            "bytes": len(artifact),
            "sha256": sha256(artifact),
        },
    }
    require_release_checkout(root, revision)
    return artifact, manifest


def compatible(path, content):
    if path.is_symlink() or (path.exists() and path.read_bytes() != content):
        raise ValueError(f"refusing to overwrite a different release output: {path.name}")


def write_new(path, content):
    compatible(path, content)
    if path.exists():
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(content)
            out.close()
            # Link atomically without replacing a concurrently published file.
            os.chmod(tmp, 0o644)
            try:
                os.link(tmp, path)
            except FileExistsError:
                compatible(path, content)
        finally:
            tmp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path, help=f"release directory for {TARGET}")
    parser.add_argument("--version", type=deb_version, required=True, help="Debian package version")
    parser.add_argument("--revision", type=full_revision, required=True, help="full clean source commit")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    try:
        artifact, manifest = package(args.bin_dir, args.version, args.revision, ROOT)
        dest = args.output_dir / manifest["artifact"]["file"]
        sidecar = dest.with_suffix(".deb.manifest.json")
        encoded = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        args.output_dir.mkdir(parents=True, exist_ok=True)
        compatible(dest, artifact)
        compatible(sidecar, encoded)
        write_new(dest, artifact)
        write_new(sidecar, encoded)
    except subprocess.CalledProcessError:
        parser.exit(1, "packaging failed: could not read the Git checkout or revision\n")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"packaging failed: {error}\n")
    print(dest)
    print(sidecar)


if __name__ == "__main__":
    main()
