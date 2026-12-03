"""Tests for repository-only Garlic authority rollout preflight."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


tool = Path(__file__).resolve().parents[1] / "tools/authority_preflight.py"
spec = importlib.util.spec_from_file_location("authority_preflight", tool)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class Preflight(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / "volume"
        self.root.mkdir()
        self.env = {
            "GARLIC_AUTHORITY_STANDBY_DIR": str(self.root),
            "GARLIC_AUTH_FILE": str(self.root / "users.json"),
            "GARLIC_INFRA_KEYS_FILE": str(self.root / "keyring.json"),
            "GARLIC_SUBSCRIPTION_DB": str(self.root / "subscription.sqlite"),
            "GARLIC_STORAGE_STATE_FILE": str(self.root / "state.json"),
            "GARLIC_PUBLIC_URL": "https://authority.example.invalid",
        }
        for name in ("users.json", "keyring.json", "subscription.sqlite", "state.authority.json"):
            (self.root / name).write_bytes(b"not read by preflight")

    def check(self, fs="ext4"):
        return module.decision("local-process", "undeclared", self.env, "exit", lambda unused: fs)

    def test_local_checks_file_metadata_and_is_not_a_production_pass(self):
        report = self.check()
        self.assertEqual(report["result"], "local_prerequisites_only")
        self.assertEqual(report["checks"], [])
        self.assertFalse(report["authorizes_production"])

    def test_rejects_unverified_storage_and_network_fs(self):
        self.assertIn("filesystem_type_unverified", self.check(None)["checks"])
        for filesystem in ("tmpfs", "nfs", "cifs", "overlay"):
            with self.subTest(filesystem=filesystem):
                self.assertIn("filesystem_not_supported", self.check(filesystem)["checks"])

    def test_missing_issuer_and_outside_registry_fail(self):
        (self.root / "state.authority.json").unlink()
        self.env["GARLIC_SUBSCRIPTION_DB"] = str(self.base / "registry.sqlite")
        self.assertIn("issuer_file_missing", self.check()["checks"])
        self.assertIn("registry_outside_standby_dir", self.check()["checks"])

    def test_reject_forwarding_node_and_credential_in_origin_without_disclosure(self):
        self.env["GARLIC_PUBLIC_URL"] = "https://do-not-print:do-not-print@auth.example.invalid"
        self.env["GARLIC_ACCOUNT_AUTHORITY"] = "https://different.example.invalid"
        report = self.check()
        self.assertIn("forwarding_node_not_authority", report["checks"])
        self.assertIn("stable_https_origin_missing_or_invalid", report["checks"])
        self.assertNotIn("do-not-print", json.dumps(report))

    @unittest.skipUnless(os.name == "posix", "local Linux standby filesystem")
    def test_reject_symlinks_hardlinks_and_duplicate_names(self):
        keyring = self.root / "keyring.json"
        keyring.unlink()
        keyring.symlink_to(self.root / "users.json")
        os.link(self.root / "subscription.sqlite", self.root / "linked.sqlite")
        result = self.check()
        self.assertIn("keyring_not_regular_same_volume_file", result["checks"])
        self.assertIn("registry_not_regular_same_volume_file", result["checks"])
        self.env["GARLIC_INFRA_KEYS_FILE"] = self.env["GARLIC_AUTH_FILE"]
        self.assertIn("duplicated_state_filenames", self.check()["checks"])

    def test_cross_host_backends_blocked_even_if_operator_declares_fencing(self):
        expected = {
            "undeclared": "fenced_backend_missing",
            "independent-copies": "independent_copies_are_not_failover",
            "network-filesystem": "shared_network_filesystem_not_supported",
            "object-snapshot": "snapshots_are_not_live_authority",
            "fenced-block": "provider_fencing_adapter_missing",
        }
        for backend, diagnostic in expected.items():
            with self.subTest(backend=backend):
                report = module.decision("cross-host", backend, {}, "exit")
                self.assertEqual(report["result"], "blocked")
                self.assertIn(diagnostic, report["checks"])
                self.assertFalse(report["authorizes_production"])

    def test_cli_cannot_return_success_for_unverified_host_failover(self):
        proc = subprocess.run([sys.executable, tool, "--scope", "cross-host",
                               "--backend", "fenced-block"], capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["result"], "blocked")
        self.assertEqual(proc.stderr, "")


if __name__ == "__main__":
    unittest.main()
