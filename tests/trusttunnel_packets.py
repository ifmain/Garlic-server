"""Run the Rust packet integration test against an independent TLS/h2 endpoint."""
import base64
import ipaddress
import os
from pathlib import Path
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading

import h2.config
import h2.connection
import h2.events
from windows_module_reload import certificates


def address(ip, port):
    return ipaddress.ip_address(ip).packed.rjust(16, b"\0") + struct.pack("!H", port)


def frame(body):
    return struct.pack("!I", len(body)) + body


class Endpoint(socketserver.BaseRequestHandler):
    def handle(self):
        src = address("127.0.0.1", 1234)
        dst = address("255.255.255.255", 9876)
        dns = address("2001:db8::1", 53)
        ipv6 = dns[:16]
        expected = {
            "_udp2": frame(src + dst + b"\x04testhello world!") + frame(src + dns + b"\0"),
            "_icmp": struct.pack("!H", 1234) + ipv6 + struct.pack("!HBH", 258, 59, 256),
        }
        replies = {
            "_udp2": frame(dst + src + b"hello world!") + frame(dns + src),
            "_icmp": struct.pack("!H", 1234) + ipv6 + struct.pack("!BBH", 129, 0, 258),
        }
        h2conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
            client_side=False, header_encoding="ascii", validate_inbound_headers=False))
        h2conn.initiate_connection()
        self.request.sendall(h2conn.data_to_send())
        channels = {}
        while chunk := self.request.recv(65536):
            for event in h2conn.receive_data(chunk):
                if isinstance(event, h2.events.RequestReceived):
                    headers = dict(event.headers)
                    name = headers[":authority"]
                    assert headers[":method"] == "CONNECT" and headers["user-agent"].endswith(" " + name)
                    assert headers["proxy-authorization"] == "Basic " + base64.b64encode(b"fixture:only").decode()
                    channels[event.stream_id] = (name, bytearray())
                    h2conn.send_headers(event.stream_id, [(":status", "200")])
                elif isinstance(event, h2.events.DataReceived):
                    name, buf = channels[event.stream_id]
                    buf.extend(event.data)
                    h2conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    assert expected[name].startswith(buf)
                    if event.data and buf == expected[name]:
                        reply = replies[name]
                        # Split the prefix, first address and tail across DATA frames.
                        for part in (reply[:1], reply[1:9], reply[9:]):
                            h2conn.send_data(event.stream_id, part)
            self.request.sendall(h2conn.data_to_send())


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        certificates(folder)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.set_alpn_protocols(["h2"])
        tls.load_cert_chain(folder / "cert.pem", folder / "key.pem")
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Endpoint) as server:
            server.daemon_threads = True
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                subprocess.run([sys.argv[1], "--ignored", "--exact", "packet_channels"],
                               timeout=15, check=True, env=dict(os.environ,
                               GARLIC_TEST_PORT=str(server.server_address[1]),
                               GARLIC_TEST_CA=str(folder / "ca.pem")))
            finally:
                server.shutdown()
