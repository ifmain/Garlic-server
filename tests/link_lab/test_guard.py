"""Synthetic state-machine tests; never invoke systemd or external network."""
from pathlib import Path
import json
import sys
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy/linux"))
import guard
import arm
import local_trial_proof as proof

class Trial(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.cfg = dict(version=2, trial_id="test-trial", node_id="test-node",
                        unit="fixture.service", start=1000, boot="boot-a")
        previous = self.root / "baseline-bytes"
        previous.write_bytes(b"previous-version")
        self.cfg.update(previous=str(previous),previous_sha256=guard.digest(previous))
        self.save(self.cfg, "config.json")
        guard.state(self.root, "watching")
        for what, name in [(guard, "boot_id"), (guard, "running_identity")]:
            p = patch.object(what, name, return_value="boot-a" if name == "boot_id" else "10:42")
            p.start()
            self.addCleanup(p.stop)

    def save(self, data, name):
        (self.root / name).write_text(json.dumps(data))

    def put(self, since, last, name="good", extra=None):
        value = dict(trial_id="test-trial", boot="boot-a", process="10:42", since=since, last=last)
        value.update(extra or {})
        self.save(value, name)

    def mark(self, at, ok=True, phase="candidate", process="10:42"):
        with patch.object(guard.time, "monotonic", return_value=at):
            return proof.heartbeat(self.root, lambda:ok, phase=phase, identity=lambda:process)

    def test_285_retained_abort_overrides_good(self):
        self.assertIsNone(guard.candidate_action(self.root, self.cfg, 1284.9))
        self.assertEqual(guard.candidate_action(self.root, self.cfg, 1285), "restoring")
        self.put(1001, 1285)
        self.assertIsNone(guard.candidate_action(self.root, self.cfg, 1569.9))
        self.assertEqual(guard.candidate_action(self.root, self.cfg, 1570), "restoring")
        (self.root/"abort").touch()
        self.assertEqual(guard.candidate_action(self.root, self.cfg, 1285), "restoring")

    def test_one_hour_is_proven_contiguous_and_bound_to_process(self):
        self.put(1000,4599.9)
        self.assertIsNone(guard.candidate_action(self.root,self.cfg,4600))
        self.put(1000,4600)
        self.assertEqual(guard.candidate_action(self.root,self.cfg,4600),"accepted")
        self.assertIsNone(guard.candidate_action(self.root,self.cfg,4615))
        with patch.object(guard,"running_identity",return_value="11:43"):
            self.assertIsNone(guard.candidate_action(self.root,self.cfg,4600))

    def test_continuity_resets_after_gap_failed_probe_or_new_pid(self):
        self.assertTrue(self.mark(1001))
        self.assertTrue(self.mark(1010))
        self.assertEqual(json.loads((self.root/"good").read_text())["since"],1001)
        self.assertFalse(self.mark(1011,ok=False))
        self.assertEqual(json.loads((self.root/"good").read_text())["last"],1010)
        self.assertTrue(self.mark(1012))
        self.assertEqual(json.loads((self.root/"good").read_text())["since"],1012)
        self.assertTrue(self.mark(1027))
        self.assertEqual(json.loads((self.root/"good").read_text())["since"],1027)
        self.assertTrue(self.mark(1028,process="11:43"))
        self.assertEqual(json.loads((self.root/"good").read_text())["since"],1028)

    def test_wrong_boot_trial_future_legacy_and_nan_ignored(self):
        for extra in (dict(boot="prior"), dict(trial_id="wrong"), dict(last=1490), dict(last=float("nan"))):
            self.put(1000,1284,extra=extra)
            self.assertEqual(guard.candidate_action(self.root,self.cfg,1285),"restoring")
        (self.root/"good").write_text("1284")
        self.assertEqual(guard.candidate_action(self.root,self.cfg,1285),"restoring")

    def test_restore_phase_requires_fresh_traffic_same_verified_process(self):
        guard.state(self.root, "awaiting-restore-proof")
        self.save(dict(start=1600, boot="boot-a", process="10:42"),"restore.json")
        self.assertFalse(self.mark(1601,phase="restored",process="11:43"))
        self.assertFalse(self.mark(1601,phase="restored",ok=False))
        self.assertIsNone(guard.restore_action(self.root,self.cfg,1601))
        self.assertEqual(guard.restore_action(self.root,self.cfg,1660),"rollback-unverified")
        self.assertTrue(self.mark(1602,phase="restored"))
        self.assertEqual(guard.restore_action(self.root,self.cfg,1602),"reverted")
        with patch.object(guard,"running_identity",return_value="11:43"):
            self.assertIsNone(guard.restore_action(self.root,self.cfg,1602))

    def test_live_executable_path_and_digest_are_both_required(self):
        executable = self.root / "isolated-sleep"
        shutil.copy2(shutil.which("sleep"), executable)
        checksum = guard.digest(executable)
        with subprocess.Popen([executable,"10"]) as proc:
            try:
                first = guard.process_identity(proc.pid, executable, checksum)
                self.assertEqual(first, guard.proc_stamp(proc.pid))
                with self.assertRaises(RuntimeError):
                    guard.process_identity(proc.pid, executable, "0"*64)
                copy = self.root / "different-inode"
                shutil.copy2(executable, copy)
                with self.assertRaises(RuntimeError):
                    guard.process_identity(proc.pid, copy, checksum)
            finally:
                proc.terminate()
                proc.wait(timeout=2)

    def test_revert_removes_override_but_does_not_claim_health(self):
        drop = self.root / "override.conf"
        drop.touch()
        with patch.object(guard, "system") as system:
            guard.revert(self.root, self.cfg, drop)
            self.assertEqual([x.args for x in system.call_args_list],
                             [("daemon-reload",), ("restart","fixture.service")])
        self.assertFalse(drop.exists())
        self.assertEqual(guard.read_event(self.root),"awaiting-restore-proof")
        with patch.object(guard, "system"), patch.object(guard,"running_identity",side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                guard.revert(self.root,self.cfg,drop)
        self.assertEqual(guard.read_event(self.root),"rollback-failed")

    def test_slow_systemd_restart_never_claims_verified_rollback(self):
        drop = self.root / "override.conf"
        drop.touch()
        observed = []
        def system(*args):
            observed.append(args)
            if args[0] == "restart":
                raise subprocess.TimeoutExpired("synthetic-systemctl", 30)
        with patch.object(guard,"system",side_effect=system):
            with self.assertRaises(subprocess.TimeoutExpired):
                guard.revert(self.root,self.cfg,drop)
        self.assertEqual(observed,[("daemon-reload",),("restart","fixture.service")])
        self.assertEqual(guard.read_event(self.root),"rollback-failed")
        self.assertFalse((self.root/"restored-good").exists())

    def test_mutated_previous_never_restarts_an_unverified_binary(self):
        drop = self.root / "override.conf"
        drop.touch()
        Path(self.cfg["previous"]).write_bytes(b"unexpected-binary")
        with patch.object(guard,"system") as system:
            with self.assertRaisesRegex(RuntimeError,"refusing to restart"):
                guard.revert(self.root,self.cfg,drop)
            system.assert_not_called()
        self.assertTrue(drop.exists())
        self.assertEqual(guard.read_event(self.root),"rollback-failed")

    def test_arm_rejects_operator_pin_mismatch_before_trial_state(self):
        trial = self.root/"arm-test"
        user = self.root/"fake-user-units"
        trial.mkdir()
        user.mkdir()
        candidate = self.root/"distinct-candidate"
        shutil.copy2(shutil.which("sleep"),candidate)
        args = SimpleNamespace(unit="test-arm-pin.service",role="drill",
            candidate=candidate,trial_id="trial-pin",node_id="test-pin",
            candidate_sha256=guard.digest(candidate),previous_sha256="0"*64)
        with subprocess.Popen([shutil.which("sleep"),"10"]) as proc:
            try:
                with patch.object(guard,"system"),patch.object(guard,"main_pid",return_value=proc.pid):
                    with self.assertRaisesRegex(ValueError,"running previous artifact"):
                        arm.arm(trial,user,args)
                self.assertFalse((trial/"config.json").exists())
                self.assertFalse((trial/"event").exists())
            finally:
                proc.terminate()
                proc.wait(timeout=2)

if __name__ == "__main__":
    unittest.main()
