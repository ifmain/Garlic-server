"""Offline, synthetic-input tests for package_deb.py (no Git writes)."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import package_deb as pack


def elf(*extra_headers):
    """Structurally sufficient test ELF, not intended for execution."""
    headers = [(1, 5, 0, 0, 0, 256, 256, 4096), *extra_headers]
    e_ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", e_ident, 2, 62, 1, 0, 64, 0, 0, 64, 56, len(headers), 0, 0, 0)
    phdrs = b"".join(struct.pack("<IIQQQQQQ", *item) for item in headers)
    return (header + phdrs).ljust(256, b"\0")


def members(data):
    assert data[:8] == b"!<arch>\n"
    out = {}
    i = 8
    while i < len(data):
        header = data[i:i+60]
        assert header[-2:] == b"\x60\n"
        name = header[:16].decode("ascii").strip().rstrip("/")
        size = int(header[48:58])
        i += 60
        out[name] = data[i:i+size]
        i += size + (size % 2)
    assert i == len(data)
    return out


class ReleasePackaging(unittest.TestCase):
    def setUp(self):
        self.rev = "a" * 40
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.binaries = self.root / "bins"
        self.binaries.mkdir()
        self.server = elf()
        self.auth = self.server[:-1] + b"\x01"
        self.snapshot = self.server[:-1] + b"\x02"
        (self.binaries / "garlic-server").write_bytes(self.server)
        (self.binaries / "garlic-auth").write_bytes(self.auth)
        (self.binaries / "registry-snapshot").write_bytes(self.snapshot)

    def checkout(self, _root, *args):
        if args[:2] == ("rev-parse", "--verify"):
            return (self.rev + "\n").encode()
        if args[0] == "status":
            return b""
        if args[0] == "show":
            return (args[1].split(":", 1)[1] + "\n").encode("ascii")
        self.fail(f"unexpected Git call {args!r}")

    def package(self, version="0.9.24-1"):
        with patch.object(pack, "git", side_effect=self.checkout):
            return pack.package(self.binaries, version, self.rev, self.root)

    def test_exact_package_and_provenance(self):
        binary, manifest = self.package()
        self.assertEqual(self.package(), (binary, manifest))
        self.assertNotEqual(self.package("0.9.24-2")[0], binary)
        self.assertEqual(manifest["source_revision"], self.rev)
        self.assertEqual(manifest["artifact"]["bytes"], len(binary))
        self.assertEqual(manifest["artifact"]["sha256"], hashlib.sha256(binary).hexdigest())
        self.assertEqual(manifest["input_sha256"], {
            "garlic-server": hashlib.sha256(self.server).hexdigest(),
            "garlic-auth": hashlib.sha256(self.auth).hexdigest(),
            "registry-snapshot": hashlib.sha256(self.snapshot).hexdigest(),
        })
        ar = members(binary)
        self.assertEqual(ar["debian-binary"], b"2.0\n")
        with tarfile.open(fileobj=io.BytesIO(ar["control.tar.gz"])) as control:
            metadata = control.extractfile("./control").read()
            self.assertIn(b"\nVersion: 0.9.24-1\n", metadata)
            self.assertIn(b"\nDepends: stunnel4\n", metadata)
            self.assertIn(b"\nSuggests: python3, python3-boto3\n", metadata)
        with tarfile.open(fileobj=io.BytesIO(ar["data.tar.gz"])) as data:
            self.assertEqual(data.extractfile("./usr/bin/garlic-server").read(), self.server)
            self.assertEqual(data.getmember("./usr/bin/garlic-server").mode, 0o755)
            for unit in ("garlic-trust-control.socket", "garlic-trust-data.socket", "garlic-trust-forward@.service", "garlic-trusttunnel.service"):
                member = "./usr/lib/systemd/user/" + unit
                self.assertEqual(data.extractfile(member).read(), f"deploy/linux/{unit}\n".encode())
                self.assertEqual(data.getmember(member).mode, 0o644)
            for name in ("stunnel-entry.conf.example", "stunnel-exit.conf.example", "trusttunnel.env.example"):
                self.assertIn("./usr/share/doc/garlic-server/examples/" + name, data.getnames())
            self.assertIn("./usr/lib/systemd/user/garlic-stunnel@.service", data.getnames())
            for suffix in ("service", "timer"):
                self.assertIn(f"./usr/lib/systemd/user/garlic-registry-sync.{suffix}", data.getnames())
            self.assertIn("./usr/share/garlic-server/authority/sync_authority.py", data.getnames())
            embedded = json.load(data.extractfile("./usr/share/doc/garlic-server/build-provenance.json"))
            for member in data.getmembers():
                name = member.name
                if member.isfile():
                    parent = name.rsplit("/", 1)[0]
                    self.assertTrue(data.getmember(parent).isdir())
                    self.assertLess(data.getmember(parent).offset, member.offset)
                if member.isfile() and name.startswith("./usr/share/doc/garlic-server/"):
                    self.assertEqual(data.extractfile(name).read(),
                                     data.extractfile(name.replace("/share/doc/", "/share/", 1)).read())
            self.assertEqual(embedded, {k: v for k, v in manifest.items() if k != "artifact"})
        if shutil.which("dpkg-deb"):
            artifact = self.root / manifest["artifact"]["file"]
            artifact.write_bytes(binary)
            self.assertEqual(subprocess.check_output(
                ["dpkg-deb", "--field", artifact, "Version"], text=True
            ).strip(), "0.9.24-1")

    def test_elf_guard(self):
        self.assertTrue(pack.static_amd64_elf(elf()))
        self.assertFalse(pack.static_amd64_elf(elf()[:20]))
        self.assertFalse(pack.static_amd64_elf(elf((3, 0, 0, 0, 0, 0, 0, 0))))
        dynamic = bytearray(elf((2, 0, 176, 0, 0, 32, 32, 8)))
        self.assertTrue(pack.static_amd64_elf(dynamic))
        struct.pack_into("<q", dynamic, 176, 1)
        self.assertFalse(pack.static_amd64_elf(dynamic))

    def test_reject_dirty_or_mismatched_revision(self):
        with patch.object(pack, "git", side_effect=[(self.rev + "\n").encode(), b"?? stray\n"]):
            with self.assertRaisesRegex(ValueError, "clean checkout"):
                pack.require_release_checkout(self.root, self.rev)
        with patch.object(pack, "git", return_value=b"unexpected\n"):
            with self.assertRaisesRegex(ValueError, "does not match"):
                pack.require_release_checkout(self.root, self.rev)

    def test_no_overwrite_of_different_output(self):
        output = self.root / "server.deb"
        pack.write_new(output, b"known")
        pack.write_new(output, b"known")
        with self.assertRaisesRegex(ValueError, "overwrite"):
            pack.write_new(output, b"different")
        self.assertEqual(output.read_bytes(), b"known")

    def test_labels(self):
        self.assertEqual(pack.deb_version("0.9.24~alpha-1"), "0.9.24~alpha-1")
        self.assertEqual(pack.full_revision(self.rev), self.rev)
        for label in ("0.9.24\nVersion: 9", "../X", "0.9.24-", "1:0.9.24", "--oops", ""):
            with self.subTest(label=label), self.assertRaises(argparse.ArgumentTypeError):
                pack.deb_version(label)
        with self.assertRaises(argparse.ArgumentTypeError):
            pack.full_revision("HEAD")


if __name__ == "__main__":
    unittest.main()
