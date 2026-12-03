"""Synthetic tests for promoting guard v2 without mutating real systemd."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy" / "linux"))
import fleet_rollout as fleet
import guard
import local_fleet_guard as local
import local_trial_promotion as promotion
from test_local_fleet_guard import Engine


class PromotionEngine(Engine):
    def __init__(self, base):
        super().__init__(base)
        self.roles = {}

    def launch(self, trial, args):
        unit, candidate, role = args[:3]
        drop = self.unit_root/(unit+".d")
        drop.mkdir(exist_ok=True)
        assert not (drop/guard.OVERRIDE_NAME).exists()
        # arm.arm's isolated drill does not reuse an existing fixture service.
        # Remove that simulated file only; never Linux user configuration.
        (self.unit_root/unit).unlink(missing_ok=True)
        super().launch(trial,args)
        self.roles[unit] = role
        f = trial/"config.json"
        cfg = json.loads(f.read_text())
        cfg["override"] = f"[Service]\nExecStart=\nExecStart={candidate} --role {role}\n"
        previous = drop/promotion.PERMANENT
        if previous.exists():
            baseline = previous.read_text().splitlines()[2].removeprefix("ExecStart=").split()[0]
            cfg["previous"] = baseline
            cfg["previous_sha256"] = guard.digest(baseline)
        guard.atomic_write(f,json.dumps(cfg))

    def sleep(self, seconds):
        event = guard.read_event(self.trial)
        super().sleep(seconds)
        if event == "armed" and guard.read_event(self.trial) == "watching":
            cfg = json.loads((self.trial/"config.json").read_text())
            drop = self.unit_root/(cfg["unit"]+".d")/guard.OVERRIDE_NAME
            guard.atomic_write(drop,cfg["override"])


class Backend:
    def __init__(self, engine):
        self.engine = engine
        self.reloads = 0
        self.mismatch = False
        self.crash = False

    def dropins(self, unit):
        return tuple(sorted((self.engine.unit_root/(unit+".d")).glob("*.conf")))

    def effective(self, unit, candidate, role):
        if self.mismatch:
            return False
        loaded = self.dropins(unit)
        return bool(loaded) and loaded[-1].read_text() == (
            f"[Service]\nExecStart=\nExecStart={candidate} --role {role}\n"
        )

    def reload(self):
        self.reloads += 1
        if self.crash:
            self.crash = False
            raise KeyboardInterrupt


class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.trials = self.root/"trials"
        self.trials.mkdir(mode=0o700)
        self.state = self.root/"state"
        self.engine = PromotionEngine(self.root)
        self.backend = Backend(self.engine)
        self.adapter = local.LocalGuardAdapter(
            self.trials,
            {f"node-{role}":local.LocalTarget(f"node-{role}.service", role) for role in ("entry","exit")},
            self.engine.proof, launch=self.engine.launch, identity=self.engine.identity,
        )
        for override in (
            patch.object(guard,"system"),
            patch.object(guard,"running_identity",side_effect=self.engine.identity),
            patch.object(guard.time,"monotonic",side_effect=self.engine.clock),
            patch.object(guard,"ACCEPT_AFTER",30),
            patch.object(guard,"FAIL_AFTER",12),
        ):
            override.start()
            self.addCleanup(override.stop)

    def plan(self, label):
        nodes = []
        for role in ("entry","exit"):
            artifact = self.root/f"{label}-{role}"
            artifact.write_bytes(("fixture only, never executed: "+artifact.name).encode())
            nodes.append(dict(id=f"node-{role}",role=role,artifact=artifact.name,
                              sha256=hashlib.sha256(artifact.read_bytes()).hexdigest()))
        manifest = self.root/(label+".json")
        manifest.write_text(json.dumps(dict(version=1,release_id=label,nodes=nodes)))
        return fleet.Plan.load(manifest)

    def run_fleet(self, plan, auto=False):
        adapter = self.adapter
        if auto:
            adapter = promotion.PromotingAdapter(adapter,self.engine.unit_root,backend=self.backend)
        return fleet.run(plan, adapter, self.state, timeout=100, interval=5,
                         clock=self.engine.clock, sleep=self.engine.sleep)

    def take_trial(self):
        trial = self.engine.trial
        cfg = json.loads((trial/"config.json").read_text())
        drop = self.engine.unit_root/(cfg["unit"]+".d")
        return trial,cfg,drop

    def promote(self, node, cfg):
        with fleet._locked(self.state):
            return promotion.promote(self.adapter, node, cfg["trial_id"],
                                     self.engine.unit_root, backend=self.backend)

    def test_promote_then_repeat_on_same_units(self):
        expected = ("node-entry","node-exit")
        first = self.plan("release-1")
        self.assertEqual(self.run_fleet(first,auto=True),expected)
        trial, old_cfg, drop = self.take_trial()
        self.assertFalse((drop/guard.OVERRIDE_NAME).exists())
        self.assertTrue((drop/promotion.PERMANENT).is_file())
        self.assertEqual(json.loads((trial/promotion.JOURNAL).read_text())["state"],"promoted")
        self.assertEqual(self.backend.reloads,2)
        self.assertFalse(self.promote(first.nodes[-1],old_cfg).adopted)
        self.assertEqual(self.run_fleet(self.plan("release-2"),auto=True),expected)
        self.assertEqual(self.backend.reloads,4)
        self.assertFalse(self.promote(first.nodes[-1],old_cfg).adopted)
        _, new_cfg, _ = self.take_trial()
        self.assertEqual(new_cfg["previous"],old_cfg["candidate"])
        self.assertTrue(Path(old_cfg["candidate"]).is_file())

    def test_failed_reload_restores_transient_and_preserves_retry(self):
        plan = self.plan("release-1")
        self.run_fleet(plan)
        trial,cfg,drop = self.take_trial()
        self.backend.mismatch = True
        with self.assertRaisesRegex(fleet.RolloutError,"transient override restored"):
            self.promote(plan.nodes[-1],cfg)
        self.assertEqual((drop/guard.OVERRIDE_NAME).read_text(),cfg["override"])
        self.assertFalse((drop/promotion.PERMANENT).exists())
        self.assertEqual(json.loads((trial/promotion.JOURNAL).read_text())["state"],"prepared")
        self.backend.mismatch = False
        self.assertTrue(self.promote(plan.nodes[-1],cfg).adopted)

    def test_process_interruption_is_resumable_after_transient_removed(self):
        plan = self.plan("release-1")
        self.run_fleet(plan)
        trial,cfg,drop = self.take_trial()
        self.backend.crash = True
        with self.assertRaises(KeyboardInterrupt):
            self.promote(plan.nodes[-1],cfg)
        self.assertEqual(json.loads((trial/promotion.JOURNAL).read_text())["state"],"prepared")
        self.assertEqual((drop/promotion.PERMANENT).read_text(),cfg["override"])
        self.assertFalse((drop/guard.OVERRIDE_NAME).exists())
        self.assertTrue(self.promote(plan.nodes[-1],cfg).adopted)

    def test_unknown_precedence_does_not_change_anything(self):
        plan = self.plan("release-1")
        self.run_fleet(plan)
        trial,cfg,drop = self.take_trial()
        guard.atomic_write(drop/"zzzzzzzzzzz-other.conf","[Service]\n")
        with self.assertRaisesRegex(fleet.RolloutError,"unmanaged drop-in"):
            self.promote(plan.nodes[-1],cfg)
        self.assertFalse((trial/promotion.JOURNAL).exists())
        self.assertEqual(self.backend.reloads,0)

    def test_fresh_authenticated_data_is_required_before_promotion(self):
        plan = self.plan("release-1")
        self.run_fleet(plan)
        trial,cfg,_ = self.take_trial()
        self.engine.allowed["candidate"] = False
        with self.assertRaisesRegex(fleet.RolloutError,"cannot re-verify"):
            self.promote(plan.nodes[-1],cfg)
        self.assertFalse((trial/promotion.JOURNAL).exists())
        self.assertEqual(self.backend.reloads,0)

    def test_execstart_must_match_complete_command_and_role(self):
        candidate = Path("/home/operator/bar")
        with patch.object(promotion.SystemdUser,"_value",return_value=(
            "{ path=/home/operator/bar ; argv[]=/home/operator/bar --role exit ;"
            " ignore_errors=no ; start_time=[x] ; }"
        )):
            self.assertTrue(promotion.SystemdUser().effective("garlic.service",candidate,"exit"))
            self.assertFalse(promotion.SystemdUser().effective("garlic.service",candidate,"entry"))
        with patch.object(promotion.SystemdUser,"_value",return_value=(
            "{ path=/home/operator/bar ; argv[]=/home/operator/bar --role exit extra ; }"
        )):
            self.assertFalse(promotion.SystemdUser().effective("garlic.service",candidate,"exit"))


if __name__ == "__main__":
    unittest.main()
