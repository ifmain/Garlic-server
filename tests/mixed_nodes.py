"""Exercise account replication and node registration in both rolling-update orders."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request

from windows_module_reload import certificates, free_port, wait


def verify(root, authority_bin, follower_bin):
    certificates(root)
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=root/"ca.pem")))

    def request(url, path, body=None, token=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        with opener.open(Request(url+path, data=data, headers=headers), timeout=4) as response:
            return json.load(response)

    def setup(label, binary, upstream=None):
        work = root/label
        work.mkdir()
        bind = f"127.0.0.1:{free_port()}"
        url = "https://" + bind
        env = {k:v for k,v in os.environ.items() if not k.startswith("GARLIC_")}
        env.update(GARLIC_PUBLIC_URL=url, GARLIC_STORAGE_BIND=bind, GARLIC_DIRECT_ONLY="1",
                   GARLIC_USER_SYNC_INTERVAL_MS="250", GARLIC_NODE_LABEL=label, GARLIC_WORKERS="1",
                   GARLIC_STORAGE_STATE_FILE=str(work/"state.json"), GARLIC_AUTH_FILE=str(work/"users.json"),
                   GARLIC_INFRA_KEYS_FILE=str(root/"keys.json"), GARLIC_NODE_IDENTITY_FILE=str(work/"identity.json"),
                   GARLIC_TLS_CERT=str(root/"cert.pem"), GARLIC_TLS_KEY=str(root/"key.pem"),
                   GARLIC_CA_CERT=str(root/"ca.pem"))
        if upstream:
            env.update(GARLIC_ACCOUNT_AUTHORITY=upstream, GARLIC_NETWORK_UPSTREAM=upstream)
        def auth(*args, secret=None):
            subprocess.run([binary/"garlic-auth.exe", *args], env=env, cwd=work, input=secret,
                           text=True, stdout=subprocess.DEVNULL, check=True, timeout=20)
        if not upstream:
            auth("keys","init",root/"keys.json","fixture")
        auth("identity","challenge",work/"identity.json",root/"keys.json",label)
        auth("users","init",work/"users.json")
        return url, env, work, auth

    def start(stack, binary, url, env, work):
        log = stack.enter_context((work/"server.log").open("wb"))
        child = subprocess.Popen([binary/"garlic-server.exe","--role","exit"], env=env, cwd=work, stdout=log, stderr=log)
        stack.callback(child.wait, 10)
        stack.callback(child.terminate)
        wait(lambda: request(url, "/v1/auth/info"))
        return child

    master, env, work, auth = setup("authority", authority_bin)
    password = secrets.token_urlsafe(24)
    auth("users","add",work/"users.json","fixture","--password-stdin",secret=password)
    with ExitStack() as stack:
        first = start(stack, authority_bin, master, env, work)
        follower, env, replica, _ = setup("replica", follower_bin, master)
        start(stack, follower_bin, follower, env, replica)
        token = request(follower, "/v1/auth/login", {"username":"fixture","password":password})["token"]
        profile = request(master, "/v1/auth/me", token=token)
        wait(lambda: request(follower, "/v1/auth/me", token=token) == profile)
        def converged():
            for node in [work, replica]:
                directory = json.loads((node/"state.network.json").read_bytes())
                if {row["url"] for row in directory["nodes"]} != {master, follower}:
                    return False
            return True
        wait(converged)
        first.terminate()
        first.wait(timeout=10)
        assert request(follower, "/v1/auth/me", token=token) == profile


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    args = parser.parse_args()
    for a,b in [(args.old,args.new),(args.new,args.old)]:
        with tempfile.TemporaryDirectory() as temp:
            verify(Path(temp),a.resolve(),b.resolve())
        print(f"PASS {a.name} authority / {b.name} replica: accounts, network directory, offline replica", flush=True)

