"""Local guard-v2 fleet integration; no real systemd or network calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy" / "linux"))
import arm
import fleet_rollout as fleet
import guard
import local_fleet_guard as local


class Engine:
    """Drives actual guard state, with temporary unit root and synthetic clock."""
    def __init__(self, base):
        self.base = base
        self.unit_root = base / "units"
        self.unit_root.mkdir()
        self.now = 100.0
        self.trial = None
        self.allowed = {"candidate": True, "restored": True}
        self.events = []
        self.probes = []
        self.stamps = {"candidate": "4242:123", "restored": "4343:124"}

    def clock(self):
        return self.now

    def identity(self, cfg, phase):
        return self.stamps[phase]

    def proof(self, node, phase):
        self.probes.append((node.id, phase))
        return self.allowed[phase]

    def launch(self, trial, args):
        if self.trial and guard.read_event(self.trial) not in guard.TERMINAL:
            raise RuntimeError("two local units armed simultaneously")
        unit, candidate, role, _, trial_id, _, node_id, _, digest = args
        assert role in ("entry", "exit")
        assert hashlib.sha256(Path(candidate).read_bytes()).hexdigest() == digest
        assert os.access(candidate, os.X_OK)
        assert (trial/"arm.py").is_file() and (trial/"guard.py").is_file()
        # Real v2 arming, with a temporary synthetic unit and no systemd.
        drill = argparse.Namespace(unit=unit, candidate=candidate, role="drill",
                                   trial_id=trial_id, node_id=node_id, candidate_sha256=digest)
        with patch.object(guard, "main_pid", return_value=os.getpid()):
            arm.arm(trial, self.unit_root, drill)
        self.trial = trial
        self.events.append((node_id, "armed"))

    def sleep(self, seconds):
        self.now += seconds
        trial = self.trial
        event = guard.read_event(trial)
        cfg = json.loads((trial/"config.json").read_text())
        if event == "armed":
            guard.state(trial, "watching")
        elif event == "watching":
            action = guard.candidate_action(trial, cfg, self.now)
            if action == "restoring":
                guard.state(trial, action)
                guard.revert(trial, cfg, self.unit_root / (cfg["unit"]+".d") / guard.OVERRIDE_NAME)
            elif action == "accepted":
                guard.state(trial, action)
                self.events.append((cfg["node_id"], action))
        elif event == "awaiting-restore-proof":
            action = guard.restore_action(trial, cfg, self.now)
            if action:
                guard.state(trial, action)
                self.events.append((cfg["node_id"], action))


class LocalGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.trials = self.root / "trials"
        self.trials.mkdir(mode=0o700)
        self.state = self.root / "state"
        self.engine = Engine(self.root)
        for override in (
            patch.object(guard, "system"),
            patch.object(guard, "running_identity", side_effect=self.engine.identity),
            patch.object(guard.time, "monotonic", side_effect=self.engine.clock),
            patch.object(guard, "ACCEPT_AFTER", 30),
            patch.object(guard, "FAIL_AFTER", 12),
        ):
            override.start()
            self.addCleanup(override.stop)
        artifacts = []
        for name in ("fixture-entry", "fixture-exit"):
            artifact = self.root / name
            artifact.write_bytes(("fixture only, never executed: "+name).encode())
            artifacts.append({"id":name, "role":name.split("-")[1], "artifact":name,
                              "sha256":hashlib.sha256(artifact.read_bytes()).hexdigest()})
        manifest = self.root/"manifest.json"
        manifest.write_text(json.dumps({"version":1,"release_id":"local-drill","nodes":artifacts}))
        self.plan = fleet.Plan.load(manifest)
        self.adapter = local.LocalGuardAdapter(
            self.trials,
            {n.id:local.LocalTarget(n.id+".service",n.role) for n in self.plan.nodes},
            self.engine.proof, launch=self.engine.launch, identity=self.engine.identity,
        )

    def run_fleet(self):
        return fleet.run(self.plan, self.adapter, self.state, timeout=100, interval=5,
                         clock=self.engine.clock, sleep=self.engine.sleep)

    def test_exact_v2_arming_then_health_acceptance_one_node_at_a_time(self):
        self.assertEqual(self.run_fleet(), ("fixture-entry","fixture-exit"))
        self.assertEqual(self.engine.events,
                         [("fixture-entry","armed"),("fixture-entry","accepted"),
                          ("fixture-exit","armed"),("fixture-exit","accepted")])
        self.assertGreater(self.engine.probes.count(("fixture-entry","candidate")), 6)
        self.assertEqual(guard.system.call_count, 8)  # all synthetic drill calls patched

    def test_failed_candidate_restores_and_stops_before_next_unit(self):
        self.engine.allowed["candidate"] = False
        with self.assertRaisesRegex(fleet.RolloutError, "reverted"):
            self.run_fleet()
        self.assertEqual(self.engine.events,[("fixture-entry","armed"),("fixture-entry","reverted")])
        self.assertNotIn(("fixture-exit","candidate"),self.engine.probes)
        self.assertGreaterEqual(self.engine.probes.count(("fixture-entry","restored")),2)

    def test_unrelated_or_missing_records_fail_closed(self):
        node = self.plan.nodes[0]
        trial_id = "1" * 32
        self.assertEqual(self.adapter.observe(node, trial_id).state,"unknown")
        with node.candidate.open() as source:
            self.adapter.arm(node, trial_id, source)
        self.assertEqual(self.adapter.observe(node, trial_id).state,"armed")
        p = self.engine.trial/"config.json"
        cfg = json.loads(p.read_bytes())
        cfg["candidate_sha256"] = "0"*64
        guard.atomic_write(p,json.dumps(cfg))
        self.assertEqual(self.adapter.observe(node, trial_id).state,"unknown")

    def test_accepted_status_requires_live_terminal_data_and_exact_identity(self):
        self.engine.allowed["candidate"] = True
        self.run_fleet()
        target = self.plan.nodes[-1]
        cfg = json.loads((self.engine.trial/"config.json").read_bytes())
        tid = cfg["trial_id"]
        self.assertEqual(self.adapter.observe(target,tid).state,"accepted")
        self.engine.allowed["candidate"] = False
        self.assertEqual(self.adapter.observe(target,tid).state,"unknown")
        self.engine.allowed["candidate"] = True
        self.engine.stamps["candidate"] = "4444:125"
        self.assertEqual(self.adapter.observe(target,tid).state,"unknown")

    def test_local_adapter_rejects_symlinked_event(self):
        node = self.plan.nodes[0]
        tid = "2"*32
        with node.candidate.open() as source:
            self.adapter.arm(node,tid,source)
        event = self.engine.trial/"event"
        fallback = self.engine.trial/"test-event-backup"
        event.rename(fallback)
        event.symlink_to(fallback)
        self.assertEqual(self.adapter.observe(node,tid).state,"unknown")


if __name__ == "__main__":
    unittest.main()
