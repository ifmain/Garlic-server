"""Exercise the installed test APK against the isolated HTTPS daemon on garliclab."""
import base64
import contextlib
import json
import os
import sqlite3
import subprocess
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def verify(work, port, session, audience, echo_port, api):
    adb = os.environ["GARLIC_TEST_ANDROID_ADB"]
    base = [adb, "-s", os.environ["GARLIC_TEST_ANDROID_SERIAL"]]
    pkg = "ru.ifmain.garlic.demo"
    def cmd(*args):
        return subprocess.check_output([*base, *map(str, args)], timeout=25).decode().strip()
    def shell(*args):
        return cmd("shell", *args)
    assert "garliclab" in cmd("emu", "avd", "name").splitlines()
    cmd("root")
    cmd("wait-for-device")
    assert shell("wm", "size").endswith("480x800")
    folder = "/data/user/0/" + pkg + "/files"
    shell("am", "force-stop", pkg)
    shell("mkdir", "-p", folder + "/garlic")
    uid = shell("stat", "-c", "%u", "/data/user/0/"+pkg)
    assert uid.isdecimal()
    def put(name, data):
        file = folder + "/" + name
        subprocess.run([*base, "shell", "cat > "+file], input=data, timeout=10, check=True)
        shell("chown", uid+":"+uid, file)
        shell("restorecon", file)
    def until(check, reason):
        for _ in range(60):
            result = check()
            if result:
                return result
            time.sleep(.25)
        raise RuntimeError(reason)
    primary = "https://127.0.0.1:19445"
    origin = "https://192.0.2.5:19446"
    encode = lambda data: base64.b64encode(data).decode()
    def approval(expires):
        payload=json.dumps(dict(version=1, ordinary_origin=primary, reserve_origin=origin,
            audience=audience, ca_der=encode((work/"ca.der").read_bytes()),
            leaf_der=encode((work/"leaf.der").read_bytes()), addresses=["192.0.2.5"],
            expires_at=expires)).encode()
        key=Ed25519PrivateKey.from_private_bytes(bytes([49])*32)
        return json.dumps(dict(payload=encode(payload), signature=encode(key.sign(
            b"Garlic Android HTTPS reserve profile v1\0"+payload)))).encode()
    with contextlib.ExitStack() as stack:
        forwards = set()
        def release_forward(local):
            if local in forwards:
                cmd("reverse","--remove","tcp:"+str(local))
                forwards.remove(local)
        for local in (19445,):
            cmd("reverse","--no-rebind","tcp:"+str(local),"tcp:"+str(port))
            forwards.add(local)
            stack.callback(release_forward,local)
        rule=["OUTPUT","-m","owner","--uid-owner",uid,"-d","192.0.2.5","-p","tcp","--dport","19446","-j","DNAT","--to-destination",f"10.0.2.2:{port}"]
        shell("iptables","-t","nat","-I",*rule)
        stack.callback(shell,"iptables","-t","nat","-D",*rule)
        for table,loop in (("iptables","127.0.0.0/8"),("ip6tables","::1/128")):
            rule=["OUTPUT","-m","owner","--uid-owner",uid,"!","-d",loop,"-j","REJECT"]
            shell(table,"-I",*rule)
            stack.callback(shell,table,"-D",*rule)
        rule=["OUTPUT","-m","owner","--uid-owner",uid,"-d","10.0.2.2","-p","tcp","--dport",str(port),"-j","ACCEPT"]
        shell("iptables","-I",*rule)
        stack.callback(shell,"iptables","-D",*rule)
        stack.callback(shell,"am","force-stop",pkg)
        now=int(time.time())
        put("garlic/client.sessions.json",json.dumps(dict(version=1,entries={primary:dict(token=session,expires_at=now+600)})).encode())
        put("registry-ca.pem",(work/"ca.pem").read_bytes())
        put("route-protocol",b"dev")
        put("android-https-reserve.approved.json",approval(now+500))
        put("vpn-events.log",b"")
        shell("input","keyevent","82")
        shell("appops","set",pkg,"ACTIVATE_VPN","allow")
        shell("am","start","-W","-n",pkg+"/org.garlic.mobile.GarlicActivity")
        with contextlib.closing(sqlite3.connect(work/"registry.db")) as db:
            model = shell("getprop", "ro.product.model").strip()
            brand = shell("getprop", "ro.product.manufacturer").strip()
            if brand and brand.lower() != "unknown" and not model.lower().startswith(brand.lower()):
                model = f"{brand} {model}"
            device=until(lambda: db.execute("SELECT installation_key FROM devices WHERE display_name=?", (model,)).fetchone(),"Android did not enroll with its model name")
            db.execute("INSERT INTO http_reserve_access VALUES (?,?)",(device[0], audience))
            db.commit()
        # Disable the primary after enrollment, leaving just the approved reserve.
        primary_rule=["OUTPUT","-m","owner","--uid-owner",uid,"-d","127.0.0.1","-p","tcp","--dport","19445","-j","REJECT"]
        shell("iptables","-I",*primary_rule)
        stack.callback(shell,"iptables","-D",*primary_rule)
        shell("input","tap","226","303")
        try:
            until(lambda: "Резерв HTTPS готов" in shell("cat",folder+"/vpn-events.log"),"Android reserve did not reach ready")
        except RuntimeError:
            with contextlib.closing(sqlite3.connect(work/"registry.db")) as db:
                grants=db.execute("SELECT COUNT(*) FROM http_reserve_grants WHERE installation_key=?",(device[0],)).fetchone()[0]
            print("Device grants issued:",grants,flush=True)
            raise
        trial=uuid.uuid4().hex
        shell("am","start","-n","lab.garlic.tunprobe/.Probe","--ei","port",str(echo_port),"--es","trial",trial)
        until(lambda: trial+" OK " in shell("logcat","-d","-t","1200","-s","GarlicTunnelTest:I"),"Separate Android UID did not echo")
        print("PASS Android system VPN: Dev HTTPS, primary disconnected, independent app echoed 8192 random bytes.",flush=True)
        assert api("/v1/reserve/http/revoke", {"device_id":device[0].hex()}, session)[0] == 200
        shell("input","tap","226","303")
        until(lambda: ".GarlicVpn" not in shell("dumpsys","activity","services",pkg),"VPN did not stop")
        shell("input","tap","226","303")
        until(lambda: "отказал устройству в доступе" in shell("cat",folder+"/vpn-events.log"),"Missing issuer refusal")
        until(lambda: ".GarlicVpn" not in shell("dumpsys","activity","services",pkg),"Refused VPN still running")
        put("android-https-reserve.approved.json",approval(now-1))
        shell("input","tap","226","303")
        until(lambda: "Профиль резерва не прошёл проверку" in shell("cat",folder+"/vpn-events.log"),"Missing local approval diagnostic")
        print("PASS Android: owner revoke rejected the next connection; expired profile failed local validation.",flush=True)
