"""Run the CLI over a loopback QUIC connection to an independent HTTP/3 peer."""
import asyncio
import base64
import functools
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from windows_module_reload import certificates
from trusttunnel_reference import verify_proxy


class Peer(QuicConnectionProtocol):
    def __init__(self, *args, targets, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = None
        self.echo = set()
        self.targets = targets

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            assert event.alpn_protocol == "h3"
            self.h3 = H3Connection(self._quic)
        if self.h3:
            for frame in self.h3.handle_event(event):
                if isinstance(frame, HeadersReceived):
                    headers = dict(frame.headers)
                    assert headers[b":method"] == b"CONNECT"
                    target = headers[b":authority"]
                    valid = headers.get(b"proxy-authorization") == b"Basic " + base64.b64encode(b"fixture:only")
                    status = b"200" if target == b"_check" else b"407" if not valid else b"200" if target in self.targets else b"403"
                    echo = status == b"200" and target != b"_check"
                    self.h3.send_headers(frame.stream_id, [(b":status",status)], end_stream=not echo)
                    if echo:
                        self.echo.add(frame.stream_id)
                elif isinstance(frame, DataReceived) and frame.stream_id in self.echo:
                    self.h3.send_data(frame.stream_id, frame.data, end_stream=frame.stream_ended)
                    if frame.stream_ended:
                        self.echo.discard(frame.stream_id)
            self.transmit()


async def test(core, folder):
    certificates(folder, dns_names=["localhost"])
    cfg = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    cfg.load_cert_chain(folder/"cert.pem",folder/"key.pem")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as reserved:
        reserved.bind(("127.0.0.1",0))
        port = reserved.getsockname()[1]
    server = await serve("127.0.0.1",port,configuration=cfg,
                         create_protocol=functools.partial(Peer,targets={b"127.0.0.1:12345"}))
    try:
        # Use a literal IPv4 address to exercise the exact test listener.
        await asyncio.to_thread(verify_proxy,core,folder,port,12345,"only",True,"127.0.0.1")
        proc = await asyncio.create_subprocess_exec(core,"trusttunnel","--http3","check",
            f"https://127.0.0.1:{port}","--credentials-stdin",stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={k:v for k,v in os.environ.items() if k != "GARLIC_TRUSTTUNNEL_CA_CERT"})
        await asyncio.wait_for(proc.communicate(json.dumps({"username":"fixture","password":"only"}).encode()),20)
        assert proc.returncode != 0, "untrusted endpoint accepted"
    finally:
        server.close()

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(test(sys.argv[1], Path(tmp)))
    print("PASS: h3, TLS verification, HTTP CONNECT and SOCKS5 echo and half-close")
