"""Forward Garlic account and membership requests between disconnected IPv4 peers."""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import ssl
import threading

GET = {"/v1/subscription/me", "/v1/infra/users/sync", "/v1/network", "/v1/auth/info",
       "/v1/infra/access", "/v1/auth/users", "/health"}
POST = {"/v1/subscription/device/view", "/v1/subscription/device/revoke", "/v1/subscription/pair/approve", "/v1/infra/challenge", "/v1/infra/prove", "/v1/infra/network/register",
        "/v1/infra/network/observation", "/v1/admin/network/policy", "/v1/auth/users",
        "/v1/infra/maintenance", "/v1/subscription/key", "/v1/auth/login", "/v1/auth/logout",
        *("/v1/auth/device/" + name for name in ("claim", "check", "renew", "release"))}


class Handler(BaseHTTPRequestHandler):
    server_version = "HTTP"
    sys_version = ""

    def log_message(self, *_):
        pass

    def forward(self):
        allowed = GET if self.command == "GET" else POST
        if self.path not in allowed:
            self.send_error(404)
            return
        sizes = self.headers.get_all("Content-Length", [])
        credentials = self.headers.get_all("Authorization", [])
        if self.headers.get_all("Transfer-Encoding", []) or len(sizes) > 1 or len(credentials) > 1:
            self.send_error(400)
            return
        size = sizes[0] if sizes else "0"
        if not size.isdecimal() or len(size) > 7 or int(size) > 1 << 20:
            self.send_error(413)
            return
        body = self.rfile.read(int(size))
        if len(body) != int(size):
            self.send_error(400)
            return
        headers = {"Content-Type": "application/json", "Connection": "close"}
        if credentials:
            headers["Authorization"] = credentials[0]
        conn = http.client.HTTPSConnection(self.server.upstream, self.server.port,
                                           context=self.server.client_tls, timeout=5)
        try:
            conn.request(self.command, self.path, body or None, headers)
            response = conn.getresponse()
            data = response.read((8 << 20) + 1)
            if len(data) > 8 << 20:
                self.send_error(502)
                return
            self.send_response(response.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (OSError, http.client.HTTPException):
            self.close_connection = True
        finally:
            conn.close()

    do_GET = do_POST = forward


class Relay(ThreadingHTTPServer):
    def verify_request(self, request, address):
        return address[0] in self.peers and self.slots.acquire(blocking=False)

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(8)
            with self.server_tls.wrap_socket(request, server_side=True) as tls:
                self.finish_request(tls, client_address)
        except OSError:
            pass
        finally:
            request.close()
            self.slots.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cert", "key", "ca"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--listen", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--allow", action="append", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--upstream", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--upstream-port", type=int, default=8443)
    args = parser.parse_args()
    with Relay((str(args.listen), args.port), Handler) as server:
        server.peers = {str(ip) for ip in args.allow}
        server.slots = threading.BoundedSemaphore(32)
        server.server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.server_tls.minimum_version = ssl.TLSVersion.TLSv1_2
        server.server_tls.load_cert_chain(args.cert, args.key)
        server.client_tls = ssl.create_default_context(cafile=args.ca)
        server.client_tls.minimum_version = ssl.TLSVersion.TLSv1_2
        server.upstream, server.port = str(args.upstream), args.upstream_port
        server.serve_forever()


if __name__ == "__main__":
    main()
