"""Prove process failover against the same authority volume over isolated loopback."""
import base64, json, os, pathlib, secrets, socket, sqlite3, ssl, subprocess, tempfile, time, uuid
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request

root = pathlib.Path(__file__).resolve().parents[1]
binaries = pathlib.Path(os.environ.get("GARLIC_QA_BIN_DIR", root/"target/debug")).resolve()
schema = root/"registry/src/schema.sql"

def certificates(folder):
    ca, ca_key, cert, key = [folder/name for name in ("ca.pem","ca-key.pem","cert.pem","tls-key.pem")]
    csr, ext = folder/"leaf.csr", folder/"leaf-ext.txt"
    def openssl(*args):
        subprocess.run(["openssl",*args],check=True,stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL,timeout=15)
    openssl("req","-new","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=Garlic QA Test CA","-addext","basicConstraints=critical,CA:TRUE",
            "-addext","keyUsage=critical,keyCertSign,cRLSign","-addext","subjectKeyIdentifier=hash",
            "-keyout",ca_key,"-out",ca)
    openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=127.0.0.1",
            "-keyout",key,"-out",csr)
    ext.write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
    openssl("x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,
            "-set_serial","1","-days","1","-extfile",ext,"-out",cert)
    return ca, cert, key

def run(folder):
    ca, cert, key = certificates(folder)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    origin=f"https://127.0.0.1:{port}"
    accounts,db=folder/"users.json",folder/"registry.sqlite"
    env={k: v for k,v in os.environ.items() if not k.startswith("GARLIC_")}
    env.update(GARLIC_REQUIRE_DEVICE_LEASE="1",GARLIC_STORAGE_BIND=f"127.0.0.1:{port}",GARLIC_PUBLIC_URL=origin,
               GARLIC_AUTH_FILE=str(accounts), GARLIC_SUBSCRIPTION_DB=str(db),
               GARLIC_STORAGE_STATE_FILE=str(folder/"state.json"), GARLIC_DIRECT_ONLY="1",
               GARLIC_AUTHORITY_STANDBY_DIR=str(folder),
               GARLIC_CA_CERT=str(ca), GARLIC_TLS_CERT=str(cert),
               GARLIC_TLS_KEY=str(key), GARLIC_INFRA_KEYS_FILE=str(folder/"keys.json"),
               GARLIC_NODE_IDENTITY_FILE=str(folder/"identity.json"), GARLIC_NODE_LABEL="fixture")
    def cli(*args, secret=None):
        subprocess.run([binaries/"garlic-auth",*args],env=env,cwd=folder,check=True,input=secret,text=True,stdout=subprocess.DEVNULL,timeout=25)
    password=secrets.token_urlsafe(24)
    cli("keys","init",env["GARLIC_INFRA_KEYS_FILE"],"test")
    cli("identity","challenge",env["GARLIC_NODE_IDENTITY_FILE"],env["GARLIC_INFRA_KEYS_FILE"],"fixture")
    cli("users","init",accounts)
    cli("users","add",accounts,"operator","--password-stdin",secret=password)
    cli("users","role",accounts,"operator","admin")
    op=build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))))
    def request(path,body=None,token=None):
        h={"Content-Type":"application/json"}
        if token: h["Authorization"]="Bearer "+token
        data=json.dumps(body).encode() if body is not None else None
        with op.open(Request(origin+path,data=data,headers=h),timeout=4) as response:
            return json.load(response)
    # The migration pre-existing owner identity is required to remain stable.
    owner = str(uuid.uuid4())
    owner_path = folder/"state.authority.json"
    owner_path.write_text(json.dumps({"owner_id": owner, "epoch": 5}))
    with sqlite3.connect(db) as conn:
        conn.executescript(schema.read_text())
        assert conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
    # Fail closed when current identity metadata is not provisioned.
    owner_path.rename(folder/"hold-owner")
    try:
        rejection = subprocess.run([binaries/"garlic-server","--role","exit"],
                                   cwd=folder,env=env,capture_output=True,timeout=5)
        assert rejection.returncode != 0 and not owner_path.exists()
    finally:
        (folder/"hold-owner").rename(owner_path)
    with (folder/"primary.log").open("w") as log:
        proc=subprocess.Popen([binaries/"garlic-server","--role","exit"],cwd=folder,env=env,stdout=log,stderr=log)
        try:
            for _ in range(40):
                if proc.poll() is not None: raise RuntimeError("Local coordinator stopped at startup")
                try: request("/v1/auth/info"); break
                except OSError as exc: last = exc; time.sleep(.25)
            else: raise RuntimeError("Local coordinator unavailable") from last
            grant = request("/v1/auth/login",{"username":"operator","password":password})
            admin=grant["token"]
            assert grant["authority"] == {"owner_id": owner, "epoch": 6}
            keys=[request("/v1/auth/users",{"action":"create","username":n},admin)["token"] for n in ("alias_old","alias_second")]
            profiles=[request("/v1/auth/me",token=k)["user"] for k in keys]
            signing=folder/"test-device.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",signing],check=True)
            public=subprocess.check_output(["openssl","pkey","-in",signing,"-pubout","-outform","DER"])[-32:]
            revoked_signing=folder/"revoked-test-device.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",revoked_signing],check=True)
            revoked_key=subprocess.check_output(["openssl","pkey","-in",revoked_signing,"-pubout","-outform","DER"])[-32:]
            scope="1"*32
            with sqlite3.connect(db) as dbconn:
                dbconn.execute("INSERT INTO subscriptions VALUES (?,?,?)",(scope,"shared",5))
                for profile in profiles:
                    dbconn.execute("INSERT INTO account_aliases VALUES (?,?,?)",(profile["user_id"],scope,profile["username"]))
                dbconn.execute("INSERT INTO devices VALUES(?,?,?,1,NULL,?)",(public,scope,"test device",None))
                dbconn.execute("INSERT INTO devices VALUES(?,?,?,1,NULL,?)",(revoked_key,scope,"revoked test device",None))
            a,b=[request("/v1/subscription/me",token=k) for k in keys]
            assert a==b and a["device_limit"]==5 and a["active_devices"]==2
            body=public+secrets.token_bytes(32)+(int(time.time())+60).to_bytes(8,"big")
            signing_payload=folder/"proof-input.bin"
            signing_payload.write_bytes(b"Garlic subscription view v1\0"+body)
            sig=subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",signing,"-rawin","-in",signing_payload])
            proof="garlic:view:v1:"+base64.urlsafe_b64encode(body+sig).decode().rstrip("=")
            assert request("/v1/subscription/device/view",{"proof":proof})==a

            from urllib.error import HTTPError

            def fresh_proof(public_key=public, signing_key=signing):
                body=public_key+secrets.token_bytes(32)+(int(time.time())+60).to_bytes(8,"big")
                signing_payload.write_bytes(b"Garlic subscription view v1\0"+body)
                sig=subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",signing_key,"-rawin","-in",signing_payload])
                return {"proof":"garlic:view:v1:"+base64.urlsafe_b64encode(body+sig).decode().rstrip("=")}

            def assert_denied(path, body, token=None):
                try:
                    request(path,body,token)
                except HTTPError as error:
                    assert 400 <= error.code < 500, error.code
                else:
                    raise AssertionError(f"{path} accepted revoked or consumed credential")

            lease=request("/v1/auth/device/claim",{"device_id":str(uuid.uuid4())},keys[0])["token"]
            assert request("/v1/auth/device/check",{"token":lease},keys[0])["ok"]
            request("/v1/auth/device/release",{"token":lease},keys[0])
            assert_denied("/v1/auth/device/check",{"token":lease},keys[0])

            assert request("/v1/subscription/device/view",fresh_proof(revoked_key,revoked_signing)) == a
            request("/v1/subscription/device/revoke",{"device_id":revoked_key.hex()},keys[0])
            assert_denied("/v1/subscription/device/view",fresh_proof(revoked_key,revoked_signing))
            a=request("/v1/subscription/me",token=keys[0])
            assert a["active_devices"] == 1

            # The standby must survive the startup wait without binding. A
            # second process inheriting the same bind address otherwise exits.
            with (folder/"standby.log").open("w") as standby_log:
                standby=subprocess.Popen([binaries/"garlic-server","--role","exit"],
                                    cwd=folder,env=env,stdout=standby_log,stderr=standby_log)
                try:
                    time.sleep(.8)
                    assert standby.poll() is None, "standby exited before handover"
                    assert json.loads(owner_path.read_text())["epoch"] == 6
                    assert request("/v1/subscription/me",token=keys[0]) == a

                    # Simulate hard process loss, not an orderly stop.
                    proc.kill()
                    proc.wait(timeout=10)
                    assert proc.returncode != 0
                    start=time.monotonic()
                    for _ in range(40):
                        assert standby.poll() is None, "standby exited during takeover"
                        try:
                            request("/v1/auth/info")
                            break
                        except OSError:
                            time.sleep(.15)
                    else:
                        raise AssertionError("standby did not become ready after active exit")
                    print(f"Same-endpoint takeover took {time.monotonic() - start:.2f} seconds",flush=True)
                    next_grant=request("/v1/auth/login",{"username":"operator","password":password})
                    assert next_grant["authority"] == {"owner_id": owner, "epoch": 7}
                    assert request("/v1/auth/me",token=admin)["user"]["username"] == "operator"
                    assert request("/v1/subscription/me",token=keys[0]) == a
                    assert request("/v1/subscription/me",token=keys[1]) == a
                    assert_denied("/v1/subscription/device/view",{"proof":proof})
                    assert request("/v1/subscription/device/view",fresh_proof()) == a
                    assert_denied("/v1/auth/device/check",{"token":lease},keys[0])

                    assert_denied("/v1/subscription/device/view",fresh_proof(revoked_key,revoked_signing))
                    request("/v1/subscription/device/revoke",{"device_id":public.hex()},keys[0])
                    assert_denied("/v1/subscription/device/view",fresh_proof())
                    assert request("/v1/subscription/me",token=keys[0])["active_devices"] == 0
                finally:
                    if standby.poll() is None:
                        standby.terminate()
                    standby.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=10)

    invalid_env=dict(env,GARLIC_PUBLIC_URL="https://127.0.0.1:1")
    outcome=subprocess.run([binaries/"garlic-server","--role","exit"],
                           cwd=folder,env=invalid_env,capture_output=True,timeout=5)
    assert outcome.returncode != 0 and b"configuration does not match" in outcome.stderr

    if pathlib.Path("/dev/shm").is_dir():
        fstype=subprocess.check_output(["stat","-f","-c","%T","/dev/shm"],text=True).strip()
        if fstype == "tmpfs":
            invalid_env=dict(env,GARLIC_AUTHORITY_STANDBY_DIR="/dev/shm")
            outcome=subprocess.run([binaries/"garlic-server","--role","exit"],cwd=folder,
                                   env=invalid_env,capture_output=True,timeout=5)
            assert outcome.returncode != 0 and b"local block filesystem" in outcome.stderr

if __name__ == "__main__":
    # Use a durable local block filesystem, not the /tmp tmpfs on some Linux hosts.
    scratch_parent = pathlib.Path(os.environ.get("GARLIC_QA_FS_PARENT", str(pathlib.Path.home())))
    with tempfile.TemporaryDirectory(prefix="garlic-auth-standby-",dir=scratch_parent) as directory:
        run(pathlib.Path(directory))
    print("PASS: live state and issuer epoch survived a fenced same-volume process takeover; old aliases and device proof stayed valid, while a released lease and consumed/revoked device proof stayed rejected.")
