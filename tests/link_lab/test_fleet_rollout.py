"""Synthetic-only tests for the one-node-at-a-time Garlic fleet controller."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy" / "linux"))
import fleet_rollout as fleet


class Adapter:
    def __init__(self):
        self.events = []
        self.pending = {}
        self.states = {}
        self.active = None
        self.arm_hook = None
        self.watch_counts = {}
        self.wrong_identity = False

    def arm(self, node, trial_id, candidate):
        assert self.active is None, "two nodes armed before acceptance"
        assert hashlib.sha256(candidate.read()).hexdigest() == node.candidate.sha256
        self.active = node.id
        self.pending[node.id] = trial_id
        self.events.append(("arm", node.id))
        if self.arm_hook is not None:
            self.arm_hook(node)

    def observe(self, node, trial_id):
        assert self.pending[node.id] == trial_id, "stale or unexpected trial"
        self.events.append(("observe", node.id))
        observed = self.states.get(node.id, "accepted")
        left = self.watch_counts.get(node.id, 0)
        if left:
            self.watch_counts[node.id] = left - 1
            observed = "watching"
        if observed in fleet.HALT or observed == "accepted":
            self.active = None
        return fleet.Observation(
            node.id, "0" * 32 if self.wrong_identity else trial_id, node.candidate.sha256, observed
        )


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.art1 = self.root / "entry"
        self.art2 = self.root / "exit"
        self.art1.write_bytes(b"fixture entry")
        self.art2.write_bytes(b"fixture exit")
        self.doc = {
            "version": 1,
            "release_id": "test-024",
            "nodes": [
                {"id": "test-entry", "role": "entry", "artifact": "entry", "sha256": self.digest(self.art1)},
                {"id": "test-exit", "role": "exit", "artifact": "exit", "sha256": self.digest(self.art2)},
            ],
        }
        self.plan = self.write_plan()
        self.state = self.root / "state"
        self.adapter = Adapter()

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def write_plan(self):
        path = self.root / "manifest.json"
        path.write_text(json.dumps(self.doc))
        return fleet.Plan.load(path)

    def execute(self, plan=None, **kw):
        return fleet.run(plan or self.plan, self.adapter, self.state, **kw)

    def journal(self):
        return json.loads((self.state / "rollouts.json").read_text())

    def test_only_accepted_enables_next_node_and_rerun_is_idempotent(self):
        self.adapter.watch_counts["test-entry"] = 2
        expected = ("test-entry", "test-exit")
        self.assertEqual(self.execute(interval=.001), expected)
        self.assertEqual(self.adapter.events, [
            ("arm", "test-entry"),
            ("observe", "test-entry"),
            ("observe", "test-entry"),
            ("observe", "test-entry"),
            ("arm", "test-exit"),
            ("observe", "test-exit"),
        ])
        self.assertIsNone(self.journal()["active"])
        self.assertEqual(self.execute(), expected)
        self.assertEqual(len(self.adapter.events), 6)

    def test_failure_leaves_durable_halt_and_locks_out_a_new_release(self):
        for state in ("reverted", "failed", "rollback-unverified", "rollback-failed"):
            with self.subTest(state=state):
                self.state = self.root / state
                self.adapter = Adapter()
                self.adapter.states["test-entry"] = state
                with self.assertRaisesRegex(fleet.RolloutError, state):
                    self.execute()
                self.assertEqual(self.journal()["releases"]["test-024"]["steps"][0]["state"], state)
                with self.assertRaisesRegex(fleet.RolloutError, state):
                    self.execute()
                self.doc["release_id"] = "test-025"
                with self.assertRaisesRegex(fleet.RolloutError, "another release"):
                    self.execute(self.write_plan())
                self.assertEqual(self.adapter.events, [("arm", "test-entry"), ("observe", "test-entry")])

    def test_operator_can_retire_only_a_verified_rollback(self):
        self.adapter.states["test-entry"] = "reverted"
        with self.assertRaises(fleet.RolloutError):
            self.execute()
        self.adapter.wrong_identity = True
        with self.assertRaisesRegex(fleet.RolloutError, "could not re-verify"):
            fleet.retire_reverted(self.plan, self.adapter, self.state)
        self.adapter.wrong_identity = False
        fleet.retire_reverted(self.plan, self.adapter, self.state)
        self.assertIsNone(self.journal()["active"])
        with self.assertRaisesRegex(fleet.RolloutError, "retired"):
            self.execute()
        self.doc["release_id"] = "test-025"
        self.adapter.states.clear()
        self.assertEqual(self.execute(self.write_plan()), ("test-entry", "test-exit"))

    def test_unrelated_observation_is_sticky_until_explicit_reconcile(self):
        self.adapter.wrong_identity = True
        with self.assertRaisesRegex(fleet.RolloutError, "unknown"):
            self.execute()
        self.adapter.wrong_identity = False
        with self.assertRaisesRegex(fleet.RolloutError, "unknown"):
            self.execute()
        self.assertEqual(fleet.reconcile_unknown(self.plan, self.adapter, self.state), "accepted")
        self.assertEqual(self.execute(), ("test-entry", "test-exit"))
        self.assertEqual(self.adapter.events.count(("arm", "test-entry")), 1)

    def test_process_interruption_does_not_arm_same_node_twice(self):
        def die(node):
            self.assertEqual(self.journal()["releases"]["test-024"]["steps"][0]["state"], "starting")
            raise KeyboardInterrupt
        self.adapter.arm_hook = die
        with self.assertRaises(KeyboardInterrupt):
            self.execute()
        self.adapter.arm_hook = None
        self.assertEqual(self.execute(), ("test-entry", "test-exit"))
        self.assertEqual(self.adapter.events.count(("arm", "test-entry")), 1)

    def test_transport_timeout_after_arm_is_not_a_retry_signal(self):
        def die(node):
            raise TimeoutError
        self.adapter.arm_hook = die
        with self.assertRaisesRegex(fleet.RolloutError, "arm result unknown"):
            self.execute()
        with self.assertRaisesRegex(fleet.RolloutError, "unknown"):
            self.execute()
        self.assertEqual(self.adapter.events, [("arm", "test-entry")])

    def test_damaged_artifact_never_reaches_adapter(self):
        self.art2.write_bytes(b"wrong")
        with self.assertRaisesRegex(fleet.RolloutError, "digest"):
            self.execute()
        self.assertFalse(self.adapter.events)

    def test_artifact_is_rechecked_before_next_arm(self):
        self.adapter.arm_hook = lambda node: self.art2.write_bytes(b"wrong")
        with self.assertRaisesRegex(fleet.RolloutError, "digest"):
            self.execute()
        self.assertEqual(self.adapter.events, [("arm", "test-entry"), ("observe", "test-entry")])

    def test_lock_blocks_competing_runs_for_other_releases(self):
        self.doc["release_id"] = "test-025"
        other = self.write_plan()
        def competing(node):
            with self.assertRaisesRegex(fleet.RolloutError, "holds the lock"):
                self.execute(other)
        self.adapter.arm_hook = competing
        self.assertEqual(self.execute(), ("test-entry", "test-exit"))

    def test_controller_timeout_never_advances(self):
        self.adapter.states["test-entry"] = "awaiting-restore-proof"
        now = [0]
        def sleep(seconds):
            now[0] += seconds
        with self.assertRaisesRegex(fleet.RolloutError, "unknown"):
            self.execute(timeout=5, interval=1, clock=lambda: now[0], sleep=sleep)
        self.assertNotIn(("arm", "test-exit"), self.adapter.events)

    def test_release_id_cannot_be_reused_for_another_manifest(self):
        self.execute()
        self.doc["nodes"].reverse()
        with self.assertRaisesRegex(fleet.RolloutError, "different manifest"):
            self.execute(self.write_plan())

    def test_duplicate_node_or_outside_artifact_refused(self):
        self.doc["nodes"][1]["id"] = self.doc["nodes"][0]["id"]
        with self.assertRaisesRegex(fleet.RolloutError, "duplicate node"):
            self.write_plan()
        self.doc["nodes"][1]["id"] = "test-exit"
        self.doc["nodes"][1]["artifact"] = "../exit"
        with self.assertRaisesRegex(fleet.RolloutError, "outside"):
            self.write_plan()


if __name__ == "__main__":
    unittest.main()
