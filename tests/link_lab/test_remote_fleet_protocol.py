"""CPU-only tests: no sockets, ssh subprocess, credential store or services."""
import base64
import contextlib
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy" / "linux"))
import fleet_rollout as fleet
import remote_fleet_protocol as rpc


def key(byte):
    return b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([byte])*32


def pin(raw):
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


class FakeChannel:
    def __init__(self):
        self.sent = []
        self.state = "accepted"
        self.negotiated_mutation = lambda ident: ident
        self.reply_mutation = lambda reply: reply
        self.last_reply = None
        self.baseline = None

    @contextlib.contextmanager
    def open(self, peer, subsystem):
        self.peer = self.negotiated_mutation(rpc.Negotiated(
            peer.host, peer.port, peer.account, peer.host_key, subsystem))
        self.baseline = peer.baseline_sha256
        yield self

    def exchange(self, payload, body, limit):
        request = rpc.decode_request(payload)
        method, size = request["method"], request["body_bytes"]
        self.sent.append((request["node"], method))
        reply = {k:request[k] for k in rpc.METADATA}
        if method == "arm":
            data = body.read()
            assert len(data) == size
            assert hashlib.sha256(data).hexdigest() == request["candidate_sha256"]
            reply.update(state="armed", proof=None)
        elif self.state in ("accepted","reverted"):
            accepted = self.state == "accepted"
            reply.update(state=self.state, proof=dict(
                nonce=request["nonce"], phase="candidate" if accepted else "restored",
                check=rpc.CHECK[request["role"]], process="12:34",
                boot_id="11111111-2222-3333-4444-555555555555", promoted=accepted,
                continuous_seconds=3600 if accepted else 0,
                running_sha256=request["candidate_sha256"] if accepted else self.baseline,
            ))
        else:
            reply.update(state=self.state, proof=None)
        encoded = self.reply_mutation(reply)
        self.last_reply = encoded
        return encoded if isinstance(encoded,bytes) else json.dumps(encoded).encode()


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        inv, plan = [], []
        self.keys = []
        for i, (name, role, endpoint, port) in enumerate((
            ("first", "entry", "fixture-1.invalid", 22),
            ("second", "exit", "2001:db8::7", 2022),
            ("third", "coordinator", "fixture-3.invalid", 22),
        ), 1):
            blob = key(i); self.keys.append(blob)
            inv.append(dict(node=name, role=role, host=endpoint, port=port,
                            account="garlic-rollout", host_key=pin(blob),
                            baseline_sha256=f"{i}"*64))
            candidate = f"{name}.bin"
            data = f"fixture-only {name}".encode()
            (self.root/candidate).write_bytes(data)
            plan.append(dict(id=name, role=role, artifact=candidate,sha256=hashlib.sha256(data).hexdigest()))
        self.doc = dict(version=1,nodes=inv)
        self.inv_path = self.root/"inventory.json"
        self.kh_path = self.root/"known_hosts"
        self.manifest = self.root/"manifest.json"
        self.manifest.write_text(json.dumps(dict(version=1,release_id="fixture-release",nodes=plan)))
        self.plan = fleet.Plan.load(self.manifest)
        self.make_inventory()
        self.channel = FakeChannel()
        self.trial = "a"*32
        self.node = self.plan.nodes[0]

    def make_inventory(self):
        self.inv_path.write_text(json.dumps(self.doc))
        self.lines = []
        for node, blob in zip(self.doc["nodes"],self.keys):
            token = node["host"] if node["port"] == 22 else f'[{node["host"]}]:{node["port"]}'
            self.lines.append(f'{token} ssh-ed25519 {base64.b64encode(blob).decode("ascii")}')
        self.kh_path.write_text("\n".join(self.lines)+"\n")

    def load(self):
        return rpc.Inventory.load(self.inv_path,self.kh_path)

    def adapter(self):
        return rpc.RemoteGuardProtocol(self.plan,self.load(),self.channel)

    def test_full_controller_with_fake_fixed_and_pinned_channel(self):
        run = self.adapter().run(self.root/"state")
        self.assertEqual(run,("first","second","third"))
        self.assertEqual(self.channel.sent, [
            ("first","arm"),("first","observe"),("second","arm"),("second","observe"),
            ("third","arm"),("third","observe"),
        ])

    def test_host_key_port_account_or_subsystem_mismatch_sends_nothing(self):
        for fields in (dict(host_key=key(99)),dict(port=222),dict(account="other"),dict(subsystem="shell")):
            with self.subTest(fields=fields):
                self.channel.negotiated_mutation = lambda ident: replace(ident,**fields)
                with self.assertRaisesRegex(fleet.RolloutError,"pinned destination"):
                    self.adapter().arm(self.node,self.trial,io.BytesIO(self.node.candidate.path.read_bytes()))
                self.assertEqual(self.adapter().observe(self.node,self.trial).state,"unknown")
        self.assertFalse(self.channel.sent)

    def test_missing_revoked_and_wrong_port_pin_fail_offline(self):
        self.kh_path.write_text("\n".join(self.lines[1:]))
        with self.assertRaisesRegex(fleet.RolloutError,"missing or revoked"):
            self.load()
        self.kh_path.write_text("\n".join(self.lines+[f"@revoked {self.lines[0]}"]))
        with self.assertRaisesRegex(fleet.RolloutError,"missing or revoked"):
            self.load()
        self.kh_path.write_text("\n".join(self.lines).replace("]:2022","]:22"))
        with self.assertRaisesRegex(fleet.RolloutError,"missing or revoked"):
            self.load()

    def test_wildcard_or_writable_file_not_trusted(self):
        self.kh_path.write_text("\n".join(self.lines).replace("fixture-1.invalid","*.invalid"))
        with self.assertRaises(fleet.RolloutError):
            self.load()
        self.make_inventory()
        self.kh_path.chmod(0o666)
        with self.assertRaisesRegex(fleet.RolloutError,"trusted local"):
            self.load()

    def test_inventory_order_and_role_must_match_plan(self):
        self.doc["nodes"][1]["role"] = "entry"
        self.make_inventory()
        with self.assertRaisesRegex(fleet.RolloutError,"order/roles"):
            self.adapter()

    def test_unrelated_reply_and_stale_nonce_never_advance(self):
        adapter = self.adapter()
        self.assertEqual(adapter.observe(self.node,self.trial).state,"accepted")
        captured = self.channel.last_reply
        self.channel.reply_mutation = lambda reply: captured
        self.assertEqual(adapter.observe(self.node,self.trial).state,"unknown")
        self.channel.reply_mutation = lambda reply: dict(reply,trial="b"*32)
        self.assertEqual(adapter.observe(self.node,self.trial).state,"unknown")

    def test_candidate_proof_must_be_promoted_and_current_role(self):
        adapter = self.adapter()
        for proof_override in (
            dict(phase="restored"),dict(running_sha256="f"*64),dict(check=rpc.CHECK["exit"]),
            dict(continuous_seconds=3599),dict(process="gone"),dict(promoted=False),
        ):
            with self.subTest(fields=proof_override):
                self.channel.reply_mutation = lambda reply: dict(reply, proof=dict(reply["proof"],**proof_override))
                self.assertEqual(adapter.observe(self.node,self.trial).state,"unknown")

    def test_a_revert_must_prove_the_current_pinned_baseline(self):
        adapter = self.adapter()
        self.channel.state = "reverted"
        self.assertEqual(adapter.observe(self.node,self.trial).state,"reverted")
        self.channel.reply_mutation = lambda reply: dict(reply,proof=dict(reply["proof"],running_sha256="d"*64))
        self.assertEqual(adapter.observe(self.node,self.trial).state,"unknown")

    def test_resume_cannot_change_inventory_under_same_release(self):
        self.channel.state = "unknown"
        with self.assertRaisesRegex(fleet.RolloutError,"unknown"):
            self.adapter().run(self.root/"state")
        self.doc["nodes"][1]["account"] = "other"
        self.make_inventory()
        with self.assertRaisesRegex(fleet.RolloutError,"different manifest"):
            self.adapter().run(self.root/"state")
        self.assertEqual(self.channel.sent,[("first","arm"),("first","observe")])

    def test_bad_control_or_non_allowlisted_method_fails_closed(self):
        adapter = self.adapter()
        self.channel.reply_mutation = lambda reply: b"x"*(rpc.MAX_CONTROL+1)
        self.assertEqual(adapter.observe(self.node,self.trial).state,"unknown")
        base = dict(version=1,method="observe",node="first",role="entry",trial=self.trial,
                    candidate_sha256=self.node.candidate.sha256,nonce="d"*64,body_bytes=0)
        for invalid in (
            dict(base,method="run"),dict(base,command="/bin/sh"),
            dict(base,body_bytes=1),dict(base,node="./other"),
        ):
            with self.assertRaises(fleet.RolloutError):
                rpc.decode_request(json.dumps(invalid).encode())


if __name__ == "__main__":
    unittest.main()
