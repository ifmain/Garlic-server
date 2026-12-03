"""Synthetic loopback fixtures for role-specific acceptance proof."""
import base64
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy" / "linux"))
import fleet_role_checks as role


def signer(public):
    return role.DeviceSigner(public, lambda message: hashlib.sha512(message).digest())


class CoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.active = signer(b"a"*32)
        self.revoked = signer(b"r"*32)
        self.check = role.CoordinatorCheck(
            "https://127.0.0.1:12889", Path("/ignored-test.pem"), "fixture_alias",
            "canary-subscription", self.active,self.revoked,
        )
        self.result = dict(id="canary-subscription",active_devices=1,
                           device_limit=5,devices=[dict(id=self.active.public.hex())])

    def run_sequence(self, statuses):
        calls=[]
        def request(_,port,ctx,method,path,end,token=None,body=None):
            calls.append((port,method,path,token,body))
            return statuses[len(calls)-1]
        with patch.object(role.CoordinatorCheck,"_request",request), patch.object(role.ssl.SSLContext,"load_verify_locations"):
            result=self.check()
        return result,calls

    def test_existing_three_endpoints_and_fresh_signed_domain(self):
        statuses=[(200,self.result),(200,self.result),(401,None)]
        result,calls=self.run_sequence(statuses)
        self.assertTrue(result)
        self.assertEqual([(c[1],c[2]) for c in calls], [
          ("GET","/v1/subscription/me"),("POST","/v1/subscription/device/view"),
          ("POST","/v1/subscription/device/view"),
        ])
        self.assertEqual(calls[0][3],self.check.alias)
        self.assertIsNone(calls[1][3])
        proofs=[]
        for call, signer_expected in zip(calls[1:],(self.active,self.revoked)):
            encoded=call[4]["proof"].removeprefix("garlic:view:v1:")
            proof = base64.urlsafe_b64decode(encoded + "="*((-len(encoded))%4))
            self.assertEqual(proof[:32], signer_expected.public)
            self.assertEqual(proof[-64:], signer_expected.sign(role.DOMAIN+proof[:-64]))
            proofs.append(proof)
        self.assertNotEqual(proofs[0][32:64],proofs[1][32:64])

    def test_outage_and_revoked_device_accepted_both_fail(self):
        for code in (200,403,404,503):
            with self.subTest(code=code):
                self.assertFalse(self.run_sequence([(200,self.result),(200,self.result),(code,None)])[0])

    def test_mismatched_scope_or_missing_device_cannot_pass(self):
        self.assertFalse(self.run_sequence([(200,self.result),(200,dict(self.result,id="other"))])[0])
        self.assertFalse(self.run_sequence([(200,dict(self.result,devices=[]))])[0])

    def test_no_external_destination_or_duplicate_device(self):
        for origin in ("http://127.0.0.1:1","https://example.invalid:1","https://127.0.0.1:1/?route=x"):
            with self.subTest(origin=origin):
                self.check=replace(self.check,origin=origin)
                self.assertEqual(self.run_sequence([]),(False,[]))


FAKE = r"""#!/usr/bin/python3
import json,socket,os,sys
if sys.argv[1]=='set-key':
    assert sys.argv[2:]==['--key-stdin',os.environ['GARLIC_CONTROL_URLS']]
    assert sys.stdin.readline().strip()=='fixture_alias'
    assert os.environ['GARLIC_ROUTE_MODE']=='ru' and os.environ['GARLIC_STORAGE_URLS']==''
    assert len(os.environ['GARLIC_REQUIRED_RELAY_EXIT'])==43
    sys.exit(0)
assert sys.argv[1:3]==['proxy','--bind']
host,port=sys.argv[3].split(':')
with socket.socket() as s:
    s.bind((host,int(port)));s.listen(2)
    with s.accept()[0] as c:
        request=b''
        while not request.endswith(b'\r\n\r\n'):
            part=c.recv(1)
            if not part: raise RuntimeError('unexpected EOF')
            request+=part
        assert request.startswith(b'CONNECT 127.0.0.1:14444 HTTP/1.1')
        c.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
        payload=b''
        while len(payload)<64: payload+=c.recv(64-len(payload))
        c.sendall(payload)
    with s.accept()[0] as c:
        assert c.recv(4096).startswith(b'GET /status ')
        body=json.dumps(dict(
            last_route=dict(origin=os.environ['GARLIC_CONTROL_URLS'],via='through_ru'),
            transport=dict(segment='client_to_entry',confirmed=True),tx_bytes=64,rx_bytes=64,
        )).encode()
        c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
"""


class EntryTests(unittest.TestCase):
    def setUp(self):
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root=Path(root.name)
        self.source=self.root/"fixture"
        self.ca=self.root/"test-fixture.pem"
        self.ca.touch()
        self.config=role.EntryCheck(
           "https://127.0.0.1:28889", self.ca, "fixture_alias",
           base64.urlsafe_b64encode(b"e"*32).decode().rstrip("="),
           14444, self.source, "0"*64,
        )

    def stage(self, script):
        self.source.write_text(script)
        return replace(self.config,client_sha256=hashlib.sha256(self.source.read_bytes()).hexdigest())

    def test_real_loopback_round_trip_uses_only_isolated_ingress_options(self):
        self.assertTrue(self.stage(FAKE)())

    def test_mismatched_pinned_binary_rejected_before_exec(self):
        self.stage(FAKE)
        self.assertFalse(self.config())

    def test_echo_alone_does_not_prove_entry_route(self):
        self.assertFalse(self.stage(FAKE.replace("via='through_ru'","via='direct'"))())

    def test_mismatched_nonce_rejected(self):
        self.assertFalse(self.stage(FAKE.replace("sendall(payload)","sendall(bytes(len(payload)))"))())


class RouteDispatch(unittest.TestCase):
    def test_role_and_phase_unavailable_returns_false(self):
        calls=[]
        proof=role.RoleProofs({"first":role.ProvisionedChecks("entry",lambda:calls.append(1) is None,None)})
        good=SimpleNamespace(id="first",role="entry")
        self.assertFalse(proof(good,"restored"))
        self.assertFalse(proof(SimpleNamespace(id="first",role="exit"),"candidate"))
        self.assertFalse(proof(SimpleNamespace(id="absent",role="entry"),"candidate"))
        self.assertFalse(calls)
        self.assertEqual(proof.check(good,"candidate"),"entry_authenticated_transfer")


if __name__ == "__main__":
    unittest.main()
