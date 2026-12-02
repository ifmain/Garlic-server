"""Exercise the native Android APK against the TLS alias fixture on a disposable emulator."""
import argparse
import contextlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

from PIL import Image

from subscription_aliases import verify




def run_android(serial, apk, screens, ca, origin, key, verify_removed, upgrade_from=None, bucket=None, exporter=None):
    if not serial.startswith("emulator-"):
        raise ValueError("this test installs an APK in an emulator")
    package = "ru.ifmain.garlic" if upgrade_from else "ru.ifmain.garlic.demo"
    adb = ["adb","-s",serial]
    def call(*args, **kwargs):
        return subprocess.check_output(adb+list(args), timeout=45, **kwargs)
    def tap(x,y):
        call("shell","input","tap",str(x),str(y))
        time.sleep(.5)
    def shot(name):
        (screens / (name+".png")).write_bytes(call("exec-out","screencap","-p"))
    def first_row_y(name):
        with Image.open(screens / (name + ".png")) as shot_image:
            image = shot_image.convert("RGB")
            card = [y for y in range(120, 600) if all(image.getpixel((x, y)) == (34, 34, 34) for x in (55,220,375))]
            assert len(card) > 24, "subscription overview missing"
            return max(card) + 52
    def enter_key():
        tap(121,208)
        call("shell","input","text",origin)
        tap(121,284)
        for i in range(0,len(key),8):
            call("shell","input","text",key[i:i+8])
            time.sleep(.15)
        tap(78,343)
    screens.mkdir(parents=True,exist_ok=True)
    port = origin.rsplit(":",1)[1]
    with contextlib.ExitStack() as cleanup:
        if upgrade_from:
            call("install","-r",str(upgrade_from))
            call("shell","monkey","-p",package,"1", stderr=subprocess.DEVNULL)
            time.sleep(2)
            call("shell","am","force-stop",package)
            legacy_dir = "/data/user/0/"+package+"/files/garlic"
            uid = call("shell","stat","-c","%u",legacy_dir).decode().strip()
            remote = legacy_dir + "/client.sessions.json"
            legacy_file = ca.parent / "android-legacy-session.json"
            legacy_file.write_text(json.dumps({"version":1,"entries":{origin:{
                "token":key,"expires_at":int(time.time())+600}}}), encoding="utf-8")
            call("push",str(legacy_file),remote)
            call("shell","chown",uid+":"+uid,remote)
            call("shell","chmod","600",remote)
            call("shell","restorecon",remote)
            digest = call("shell","sha256sum",remote)
            cleanup.callback(call,"shell","rm","-f",remote)
        call("install","-r",str(apk))
        if upgrade_from:
            assert call("shell","sha256sum",remote) == digest
            assert call("shell","stat","-c","%u",legacy_dir).decode().strip() == uid
        call("shell","am","force-stop",package)
        call("shell","am","start","-W","-n",package+"/android.app.NativeActivity")
        time.sleep(2)
        assert call("shell","id","-u").strip() == b"0", "test CA provisioning needs a root-capable emulator"
        files = "/data/user/0/"+package+"/files"
        owner = call("shell","stat","-c","%u",files).decode().strip()
        private_ca = files + "/registry-ca.pem"
        call("push",str(ca),private_ca)
        call("shell","chown",owner+":"+owner,private_ca)
        call("shell","restorecon",private_ca)
        cleanup.callback(call,"shell","rm","-f",private_ca)
        call("reverse","tcp:"+port,"tcp:"+port)
        cleanup.callback(call,"reverse","--remove","tcp:"+port)
        tap(300,764)
        shot("login")
        if not upgrade_from:
            import base64
            import cv2
            import ssl
            from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request

            opener=build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))))
            def request(path,body=None):
                raw=None if body is None else json.dumps(body).encode()
                req=Request(origin+"/v1/subscription/"+path,data=raw,headers={
                    "Authorization":"Bearer "+key,"Content-Type":"application/json"})
                with opener.open(req,timeout=8) as response:
                    return json.load(response)
            before=request("me")["active_devices"]
            codes=[]
            decoder=cv2.QRCodeDetectorAruco()
            for attempt in range(2):
                tap(130,415)
                code=""
                for _ in range(12):
                    shot("pairing")
                    code,_,_=decoder.detectAndDecode(cv2.imread(str(screens/"pairing.png")))
                    if code: break
                    time.sleep(.25)
                assert code.startswith("garlic:pair:v1:"),"Android QR unreadable"
                assert request("pair/approve",{"code":code,"name":"Android QR"})["approved"]
                codes.append(base64.urlsafe_b64decode(code.rsplit(":",1)[1]+"==="))
                assert request("me")["active_devices"]==before+1
                call("shell","am","force-stop",package)
                call("shell","am","start","-W","-n",package+"/android.app.NativeActivity")
                time.sleep(2)
                tap(300,764)
            assert codes[0][:32]==codes[1][:32] and codes[0][32:64]!=codes[1][32:64]
            tap(121,208)
            call("shell","input","text",origin)
            tap(111,458)
            for _ in range(25):
                shot("qr-login")
                try: first_row_y("qr-login")
                except AssertionError: time.sleep(.3)
                else: break
            else: raise AssertionError("Paired Android could not read its subscription without a legacy key")
            call("shell","am","force-stop",package)
            call("shell","am","start","-W","-n",package+"/android.app.NativeActivity")
            time.sleep(2)
            tap(300,764)
            if bucket:
                import secrets
                import uuid
                group=request("me")["id"]
                compact=uuid.UUID(group).hex
                remote="s3://"+bucket+"/"+uuid.uuid4().hex
                recipient=json.loads(subprocess.check_output([exporter,"new-recipient"]))["public"]
                seed=ca.parent/"android-export.seed"
                seed.write_bytes(secrets.token_bytes(32))
                def publish_view():
                    out=ca.parent/uuid.uuid4().hex
                    pin=subprocess.check_output([exporter,"export",ca.parent/"registry.sqlite",uuid.uuid4().hex,recipient,seed,out],text=True).strip()
                    subprocess.run(["yc","storage","s3","cp",str(out/compact),remote,"--quiet"],check=True,timeout=60)
                    return pin
                pin=publish_view()
                cleanup.callback(subprocess.run,["yc","storage","s3","rm",remote,"--quiet"],check=True,timeout=60)
                url=subprocess.check_output(["yc","storage","s3","presign",remote,"--expires-in","600"],text=True,timeout=60).strip()
                grantfile=ca.parent/"snapshot-downloads.json"
                grantfile.write_text(json.dumps({compact:{"scope":compact,"publisher":pin,"url":url,"expires_at":int(time.time())+600}}))
                cleanup.callback(grantfile.unlink,missing_ok=True)
                enter_key()
                for _ in range(30):
                    if subprocess.run(adb+["shell","test","-s",files+"/subscription-download.sealed"]).returncode==0: break
                    time.sleep(.5)
                else: raise AssertionError("Android did not save its protected download grant")
                call("reverse","--remove","tcp:"+port)
                def restart():
                    call("shell","am","force-stop",package)
                    call("shell","am","start","-W","-n",package+"/android.app.NativeActivity")
                    time.sleep(2)
                    tap(300,764)
                restart()
                enter_key()
                for _ in range(25):
                    shot("s3-subscription")
                    try: row_y=first_row_y("s3-subscription")
                    except AssertionError: time.sleep(.3)
                    else: break
                else: raise AssertionError("Subscription unavailable with coordinator disconnected")
                tap(130,row_y+20)
                for _ in range(25):
                    shot("s3-devices")
                    try: first_row_y("s3-devices")
                    except AssertionError: time.sleep(.3)
                    else: break
                else: raise AssertionError("Cloud device list missing")
                request("device/revoke",{"device_id":codes[0][:32].hex()})
                publish_view()
                restart()
                enter_key()
                time.sleep(3)
                shot("s3-revoked")
                try: first_row_y("s3-revoked")
                except AssertionError: pass
                else: raise AssertionError("Revoked installation still reads the new snapshot")
                grantfile.unlink()
                call("reverse","tcp:"+port,"tcp:"+port)
                restart()
            request("device/revoke",{"device_id":codes[0][:32].hex()})
            assert request("me")["active_devices"]==before
        # Layout for the 480x800 API 30 native-activity test profile.
        if upgrade_from:
            tap(115,210)
        else:
            enter_key()
        time.sleep(2)
        shot("subscription")
        tap(125,first_row_y("subscription"))
        time.sleep(1)
        shot("devices")
        tap(421,first_row_y("devices"))
        shot("confirmation")
        tap(357,437)
        time.sleep(1)
        shot("after-revoke")
        verify_removed()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("binaries","schema","apk","screens"):
        p.add_argument(name,type=Path)
    p.add_argument("--emulator",required=True)
    p.add_argument("--upgrade-from",type=Path)
    p.add_argument("--bucket")
    p.add_argument("--exporter",type=Path)
    args = p.parse_args()
    if args.bucket and not args.exporter: p.error("--bucket requires --exporter")
    with tempfile.TemporaryDirectory() as folder:
        verify(Path(folder),args.binaries.resolve(),args.schema.resolve(),
               android=lambda *rest: run_android(args.emulator,args.apk.resolve(),args.screens.resolve(),*rest,upgrade_from=args.upgrade_from,bucket=args.bucket,exporter=args.exporter.resolve() if args.exporter else None))
    print("PASS: native Android login, list and revoke on local TLS coordinator")
