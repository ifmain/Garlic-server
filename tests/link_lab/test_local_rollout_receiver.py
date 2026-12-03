"""Local in-memory tests for fixed rollout receiver; no SSH or services."""
import argparse
import base64
import contextlib
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"deploy/linux"))
import arm as local_arm
import fleet_rollout as fleet
import guard
from local_fleet_guard import LocalGuardAdapter, LocalTarget
import local_rollout_receiver as recv
import remote_fleet_protocol as protocol
from fleet_role_checks import ProvisionedChecks, RoleProofs


def pinned(byte):
    return b"\0\0\0\x0bssh-ed25519\0\0\0\x20"+bytes([byte])*32


def fingerprint(byte):
    return "SHA256:"+base64.b64encode(hashlib.sha256(pinned(byte)).digest()).decode().rstrip("=")


class FakeBackend:
    def __init__(self, baseline):
        self.running=baseline
        self.events=[]
        self.state="armed"
        self.last=None
        self.crash=False
        self.mutate=lambda receipt:receipt

    def arm(self, policy, trial, binary):
        if self.running!=policy.baseline_sha256:
            raise fleet.RolloutError("running baseline did not match under activation lock")
        data=binary.read()
        assert hashlib.sha256(data).hexdigest()==policy.candidate_sha256
        self.events.append((trial,"arm"))
        self.last=recv.Receipt(policy.node,policy.role,policy.unit,trial,policy.candidate_sha256,
                               policy.baseline_sha256,"armed")
        if self.crash:
            raise KeyboardInterrupt
        return self.last

    def observe(self, policy, trial):
        self.events.append((trial,"observe"))
        if self.state in ("accepted","reverted"):
            accepted=self.state=="accepted"
            running=policy.candidate_sha256 if accepted else policy.baseline_sha256
            self.running=running
            return self.mutate(replace(self.last,state=self.state,process="35:61",
                boot_id="11111111-2222-3333-4444-555555555555",running_sha256=running,
                continuous_seconds=3600 if accepted else 0,promoted=accepted))
        return self.mutate(replace(self.last,state=self.state))


class Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.dir=self.root/"receiver-state"
        self.data=b"operator-approved candidate for local testing"
        self.candidate=self.root/"candidate"
        self.candidate.write_bytes(self.data)
        self.candidate_digest=self.sha(self.data)
        self.policy=self.policy_for(self.candidate_digest,"f"*64)
        self.backend=FakeBackend(self.policy.baseline_sha256)
        self.trial="1"*32
        self.allowed=dict(candidate=True,restored=True)
        self.checks=RoleProofs({"first":ProvisionedChecks("entry",
            lambda:self.allowed["candidate"],lambda:self.allowed["restored"])})
        self.caller=recv.IsolatedCaller("operator",fingerprint(1),isolated=True)
        self.receiver=self.make(self.policy)

    @staticmethod
    def sha(data):
        return hashlib.sha256(data).hexdigest()

    def policy_for(self, candidate, baseline):
        path=self.root/"policy.json"
        path.write_text(json.dumps(dict(version=1,node="first",role="entry",unit="garlic-entry.service",
            candidate_sha256=candidate,baseline_sha256=baseline,operator_account="operator",
            operator_key_sha256=fingerprint(1))))
        return recv.ReceiverPolicy.load(path)

    def make(self, policy):
        return recv.LocalRolloutReceiver(self.dir,policy,self.backend,self.checks,enable_isolated_dispatch=True)

    def frame(self, method, **fields):
        payload=dict(version=1,method=method,node="first",role="entry",trial=self.trial,
                     candidate_sha256=self.candidate_digest,nonce="e"*64,
                     body_bytes=len(self.data) if method=="arm" else 0)
        return json.dumps(dict(payload,**fields)).encode()

    def arm(self, body=None, **fields):
        body=io.BytesIO(self.data) if body is None else body
        return json.loads(self.receiver.handle_local(self.caller,self.frame("arm",**fields),body))

    def observe(self, **fields):
        return json.loads(self.receiver.handle_local(self.caller,self.frame("observe",**fields),None))

    def test_disabled_by_default_and_rejects_wrong_operator_without_body_reads(self):
        class NoRead:
            def read(self,_):
                raise AssertionError("not authorized to read")
        control, body=self.frame("arm"), NoRead()
        disabled=recv.LocalRolloutReceiver(self.dir,self.policy,self.backend,self.checks)
        with self.assertRaisesRegex(fleet.RolloutError,"identity not authorized"):
            disabled.handle_local(self.caller,control,body)
        for caller in (replace(self.caller,key_sha256=fingerprint(2)),replace(self.caller,isolated=False)):
            with self.assertRaisesRegex(fleet.RolloutError,"identity not authorized"):
                self.receiver.handle_local(caller,control,body)
        self.assertFalse(self.dir.exists())

    def test_malformed_or_unprovisioned_payload_never_arms(self):
        cases=((io.BytesIO(b"x"*len(self.data)),{}),
               (io.BytesIO(self.data+b"x"),{}),
               (io.BytesIO(self.data[:-1]),{}),
               (io.BytesIO(self.data),{"role":"exit"}),
               (io.BytesIO(self.data),{"command":"sh"}),
               (io.BytesIO(self.data),{"candidate_sha256":"8"*64}))
        for body, fields in cases:
            with self.subTest(fields=fields), self.assertRaises(fleet.RolloutError):
                self.arm(body,**fields)
        self.assertFalse(self.backend.events)

    def test_replayed_arm_or_other_active_trial_never_starts_second(self):
        self.assertEqual(self.arm()["state"],"armed")
        with self.assertRaisesRegex(fleet.RolloutError,"already received"):
            self.make(self.policy).handle_local(self.caller,self.frame("arm"),io.BytesIO(self.data))
        with self.assertRaisesRegex(fleet.RolloutError,"unresolved trial"):
            self.arm(trial="2"*32)
        self.assertEqual(self.backend.events,[(self.trial,"arm")])

    def test_receiver_restarts_and_recovers_by_observe_not_rearm(self):
        self.backend.crash=True
        with self.assertRaises(KeyboardInterrupt):
            self.arm()
        self.receiver=self.make(self.policy)
        with self.assertRaisesRegex(fleet.RolloutError,"already received"):
            self.arm()
        self.backend.state="accepted"
        reply=self.observe(nonce="a"*64)
        self.assertEqual(reply["state"],"accepted")
        self.assertEqual(reply["proof"]["nonce"],"a"*64)
        self.assertEqual(self.backend.events,[(self.trial,"arm"),(self.trial,"observe")])

    def test_pinned_running_baseline_precondition_never_retried(self):
        self.backend.running="a"*64
        self.assertEqual(self.arm()["state"],"unknown")
        self.assertFalse(self.backend.events)
        self.backend.running=self.policy.baseline_sha256
        with self.assertRaisesRegex(fleet.RolloutError,"already received"):
            self.arm()

    def test_terminal_proof_requires_matching_live_receipt_and_role_check(self):
        self.arm()
        self.backend.state="accepted"
        self.allowed["candidate"]=False
        self.assertEqual(self.observe()["state"],"unknown")
        self.allowed["candidate"]=True
        self.backend.mutate=lambda receipt: replace(receipt,unit="other.service")
        self.assertEqual(self.observe()["state"],"unknown")
        self.backend.mutate=lambda receipt: replace(receipt,promoted=False)
        self.assertEqual(self.observe()["state"],"unknown")
        self.backend.mutate=lambda receipt:receipt
        reply=self.observe()
        self.assertEqual(reply["state"],"accepted")
        self.assertEqual(reply["proof"]["check"],protocol.CHECK["entry"])
        self.backend.state="reverted"
        self.assertEqual(self.observe()["state"],"unknown")

    def test_repeat_requires_approved_baseline_and_cannot_reuse_receipt(self):
        self.arm()
        self.backend.state="accepted"
        self.assertEqual(self.observe()["state"],"accepted")
        before=self.candidate_digest
        self.data=b"a different approved fixture"
        self.candidate_digest=self.sha(self.data)
        bad=self.policy_for(self.candidate_digest,"b"*64)
        self.receiver=self.make(bad)
        with self.assertRaisesRegex(fleet.RolloutError,"unexpected previous"):
            self.arm(trial="2"*32)
        good=self.policy_for(self.candidate_digest,before)
        self.receiver=self.make(good)
        self.assertEqual(self.arm(trial="2"*32)["state"],"armed")
        self.assertEqual(self.observe()["state"],"unknown")

    def test_isolated_guard_launcher_passes_pinned_baseline_to_v2_arm(self):
        trial_root=self.root/"trials"
        user_units=self.root/"units"
        trial_root.mkdir(mode=0o700)
        user_units.mkdir(mode=0o700)
        baseline=guard.digest(Path(f"/proc/{os.getpid()}/exe"))
        policy=self.policy_for(self.candidate_digest,baseline)
        node=fleet.Node("first","entry",fleet.Candidate(self.candidate,self.candidate_digest))
        captured=[]
        def launch(directory,args):
            captured.append(tuple(args))
            ns=argparse.Namespace(unit=args[0],candidate=args[1],role="drill",trial_id=args[4],
                                  node_id=args[6],candidate_sha256=args[8],previous_sha256=args[10])
            assert args[9]=="--previous-sha256"
            with patch.object(guard,"system"), patch.object(guard,"main_pid",return_value=os.getpid()):
                local_arm.arm(directory,user_units,ns)
        adapter=LocalGuardAdapter(trial_root,{"first":LocalTarget(policy.unit,"entry")},
                                  self.checks,launch=launch)
        backend=recv.IsolatedGuardBackend(adapter,node,user_units,object())
        self.receiver=recv.LocalRolloutReceiver(self.dir,policy,backend,self.checks,enable_isolated_dispatch=True)
        self.assertEqual(self.arm()["state"],"armed")
        self.assertEqual(captured[0][-1],baseline)
        self.assertEqual(self.observe()["state"],"armed")

    def test_pinned_protocol_to_receiver_in_memory(self):
        this=self
        class Channel:
            @contextlib.contextmanager
            def open(self, peer, subsystem):
                self.peer=protocol.Negotiated(peer.host,peer.port,peer.account,peer.host_key,subsystem)
                yield self
            def exchange(self, data, body, response_limit):
                if protocol.decode_request(data)["method"]=="observe":
                    this.backend.state="accepted"
                return this.receiver.handle_local(this.caller,data,body)
        inv=self.root/"remote.json"
        inv.write_text(json.dumps(dict(version=1,nodes=[dict(
            node="first",role="entry",host="test.invalid",port=22,account="operator",
            host_key=fingerprint(2),baseline_sha256=self.policy.baseline_sha256)])))
        keys=self.root/"known_hosts"
        formatted=base64.b64encode(pinned(2)).decode()
        keys.write_text(f"test.invalid ssh-ed25519 {formatted}\n")
        names=protocol.Inventory.load(inv,keys)
        manifest=self.root/"manifest.json"
        manifest.write_text(json.dumps(dict(version=1,release_id="fixture",nodes=[dict(
            id="first",role="entry",artifact=self.candidate.name,sha256=self.candidate_digest)])))
        remote=protocol.RemoteGuardProtocol(fleet.Plan.load(manifest),names,Channel())
        self.assertEqual(remote.run(self.root/"controller-state"),("first",))
        self.assertEqual([name for _,name in self.backend.events],["arm","observe"])


if __name__=="__main__":
    unittest.main()
