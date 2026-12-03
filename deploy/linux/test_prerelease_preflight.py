"""Offline prerelease preflight tests; real clients can use artifacts mode."""
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

import prerelease_preflight as check

DIGEST = "e" * 64
REV = "a" * 40


class PrereleasePreflight(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_explicit_push_match_fail_closed(self):
        approved = "ssh://git@git.example.invalid/services/garlic.git"
        with patch.object(check, "git", return_value=approved + "\n") as git:
            self.assertEqual(check.verify_server_remote(self.root, "server-release", approved),
                             {"remote": "server-release", "host": "git.example.invalid"})
            self.assertEqual(git.call_args.args[-5:], ("remote", "get-url", "--push", "--all", "server-release"))
        for actual in (approved + "\n" + approved + "\n", "ssh://git@git.example.invalid/another/repo.git\n",
                       "https://github.com/proj/repo.git\n",
                       "https://private-token@git.example.invalid/services/garlic.git\n"):
            with self.subTest(actual=actual), patch.object(check, "git", return_value=actual):
                with self.assertRaises(check.PreflightError) as error:
                    check.verify_server_remote(self.root, "server-release", approved)
                self.assertNotIn("private-token", str(error.exception))
        for bad in ("ssh://git@SSH.GITHUB.COM./p/r.git", "https://githubusercontent.com/org/repo",
                    "https://git.example.invalid/p/r.git?private-token", "file:///repo", "git::external",
                    "git@example.invalid:path/%2fr", "https://git.example.invalid/../repo.git"):
            with self.subTest(bad=bad), self.assertRaises(check.PreflightError):
                check.approved_remote_key(bad)

    def test_separate_checkout_git_objects_required(self):
        client_dir, server_dir = self.root / "client" / ".git", self.root / "server" / ".git"
        with patch.object(check, "git", side_effect=[str(client_dir), str(server_dir)]):
            check.require_separate_checkouts(self.root, self.root)
        with patch.object(check, "git", return_value=str(client_dir)):
            with self.assertRaisesRegex(check.PreflightError, "separate Git repositories"):
                check.require_separate_checkouts(self.root, self.root)

    def test_pinned_tag_and_checkout(self):
        with patch.object(check, "git", side_effect=[REV + "\n", "", REV + "\n", "tag\n"]):
            check.require_clean(self.root, REV, "client")
            self.assertEqual(check.check_tag(self.root, REV, "alpha-0.9.24", "0.9.24"),
                             {"name": "alpha-0.9.24", "annotated": True})
        with patch.object(check, "git", side_effect=[REV + "\n", "?? new"]):
            with self.assertRaisesRegex(check.PreflightError, "not clean"):
                check.require_clean(self.root, REV, "client")
        with patch.object(check, "git", return_value=("b" * 40) + "\n"):
            with self.assertRaisesRegex(check.PreflightError, "does not identify"):
                check.check_tag(self.root, REV, "alpha-0.9.24", "0.9.24")
        with self.assertRaisesRegex(check.PreflightError, "must match"):
            check.check_tag(self.root, REV, "v0.9.24", "0.9.24")

    def test_apk_id_code_version_and_certificate(self):
        path = self.root / "fixture.apk"
        badging = "package: name='ru.ifmain.garlic' versionCode='47' versionName='0.9.24'\n"
        signer = f"Signer #1 certificate SHA-256 digest: {DIGEST}\n"
        with patch.object(check, "run_local", side_effect=[badging, signer]):
            result = check.apk_metadata(path, "aapt", "java", "signer.jar", "ru.ifmain.garlic", "47", "0.9.24", DIGEST)
            self.assertEqual(result["application_id"], "ru.ifmain.garlic")
        with patch.object(check, "run_local", return_value=badging):
            with self.assertRaisesRegex(check.PreflightError, "wrong APK package"):
                check.apk_metadata(path, "aapt", "java", "signer.jar", "ru.ifmain.garlic.preview", "47", "0.9.24", DIGEST)
        with patch.object(check, "run_local", side_effect=[badging, signer.replace(DIGEST, "f" * 64)]):
            with self.assertRaisesRegex(check.PreflightError, "unexpected APK signer"):
                check.apk_metadata(path, "aapt", "java", "signer.jar", "ru.ifmain.garlic", "47", "0.9.24", DIGEST)

    def test_exact_filenames_and_explicit_preview(self):
        files = {
            "Garlic-0.9.24-alpha-Windows-x64.zip": b"windows",
            "Garlic-0.9.24-alpha-Android-Upgrade.apk": b"upgrade",
            "garlic-alpha.apk": b"upgrade",
            "Garlic-0.9.24-alpha-Android-Preview.apk": b"preview",
            "Garlic-Demo-Android.apk": b"demo",
        }
        def digest(name):
            return hashlib.sha256(files[name]).hexdigest()
        for name, data in files.items():
            (self.root / name).write_bytes(data)
        args = SimpleNamespace(
            version="0.9.24", artifacts_dir=self.root, aapt="aapt", java="java",
            apksigner_jar="signer.jar", android_version_code="47", android_certificate_sha256=DIGEST,
            windows_sha256=digest("Garlic-0.9.24-alpha-Windows-x64.zip"),
            android_upgrade_sha256=digest("Garlic-0.9.24-alpha-Android-Upgrade.apk"),
            android_preview_sha256=None,
        )
        with patch.object(check, "check_windows"), patch.object(check, "apk_metadata", return_value={}) as meta:
            self.assertEqual([x["kind"] for x in check.check_artifacts(args)], ["windows", "android_upgrade", "android_legacy_download"])
            self.assertEqual(meta.call_args.args[4], "ru.ifmain.garlic")
            args.android_preview_sha256 = digest("Garlic-0.9.24-alpha-Android-Preview.apk")
            self.assertEqual([x["kind"] for x in check.check_artifacts(args)],
                             ["windows", "android_upgrade", "android_preview", "android_legacy_download"])
            self.assertEqual(meta.call_args.args[4], "ru.ifmain.garlic.preview")
            legacy = self.root / "garlic-alpha.apk"
            legacy.unlink()
            with self.assertRaisesRegex(check.PreflightError, "missing regular file"):
                check.check_artifacts(args)
            legacy.write_bytes(b"preview")
            with self.assertRaisesRegex(check.PreflightError, "differs from upgrade"):
                check.check_artifacts(args)
            legacy.write_bytes(b"upgrade")
            (self.root / "Garlic-0.9.24-alpha-Android-Upgrade.apk").write_bytes(b"demo")
            with self.assertRaisesRegex(check.PreflightError, "SHA-256 mismatch"):
                check.check_artifacts(args)

    def test_zip_structure(self):
        path = self.root / "windows.zip"
        exes = ("Garlic.exe", "GarlicManager.exe", "garlic-internal-network.exe",
                "garlic-snapshot-reader.exe", "vcruntime140.dll", "wintun.dll")
        with zipfile.ZipFile(path, "w") as z:
            for name in exes:
                z.writestr("Garlic/" + name, b"MZfixture")
        check.check_windows(path)
        with zipfile.ZipFile(path, "a") as z:
            z.writestr("Garlic/../demo.exe", b"MZbad")
        with self.assertRaisesRegex(check.PreflightError, "unsafe"):
            check.check_windows(path)


if __name__ == "__main__":
    unittest.main()
