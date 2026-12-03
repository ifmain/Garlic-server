"""Exercise publication retries and renewal with the actual Linux exporter and isolated objects."""
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import uuid

from sync_authority import sync


class Store:
    def __init__(self):
        self.data = {}
        self.puts = 0
        self.fail = True
        self.renewals = 0

    def put_object(self, *, Bucket, Key, Body):
        self.puts += 1
        self.data[Key] = Body

    def get_object(self, *, Bucket, Key):
        return {"Body": io.BytesIO(b"" if self.fail else self.data[Key])}

    def generate_presigned_url(self, operation, *, Params, ExpiresIn):
        self.renewals += 1
        return f"https://example.invalid/{Params['Key']}?fixture={self.renewals}"

    def delete_object(self, *, Bucket, Key):
        self.data.pop(Key, None)


def verify(tool, schema, folder):
    base = folder/"registry"
    base.mkdir()
    (base/"registry-snapshot").symlink_to(tool)
    scope, sub = uuid.uuid4().hex, uuid.uuid4().hex
    recipient = json.loads(subprocess.check_output([tool,"new-recipient"]))["public"]
    (base/"snapshot-recipient.json").write_text(json.dumps({"scope":scope,"recipient":recipient}))
    seed = base/"snapshot-signing.seed"
    seed.write_bytes(bytes(range(32)))
    path = base/"subscriptions.sqlite"
    db = sqlite3.connect(path)
    db.executescript(schema.read_text())
    db.execute("INSERT INTO subscriptions VALUES (?,?,?)",(sub,"fixture",5))
    db.commit()
    pin = subprocess.check_output([tool,"export",path,scope,recipient,seed,folder/"initial"]).decode().strip()
    store = Store()
    def run(at):
        return sync(base,store,"fixture",pin,lambda:at)
    try:
        run(10)
    except RuntimeError as error:
        assert str(error) == "download differs from encrypted backup"
    else:
        raise AssertionError("corrupt readback accepted")
    assert json.loads((base/"s3-sync-state.json").read_bytes())["pending"]
    assert (folder/"registry-backup/registry.sqlite.age").is_file()
    store.fail = False
    assert run(20) == "published"
    grant = json.loads((base/"snapshot-downloads.json").read_bytes())[sub]
    status_key = "s/" + grant["node_status"]["scope"]
    assert set(store.data) == {sub,scope,status_key}
    assert (folder/"registry-backup/node-status.age").read_bytes() == store.data[status_key]
    writes = store.puts
    assert run(21) == "current"
    assert run(2800) == "renewed"
    assert writes == store.puts and store.renewals == 4
    grants_path = base / "snapshot-downloads.json"
    old_grants = json.loads(grants_path.read_bytes())
    del old_grants[sub]["node_status"]
    grants_path.write_text(json.dumps(old_grants))
    assert run(2800) == "renewed" and store.puts == writes
    assert json.loads(grants_path.read_bytes())[sub]["node_status"]["scope"] == status_key[2:]
    before = db.serialize()
    db.execute("UPDATE subscriptions SET device_limit=11")
    db.commit()
    store.fail = True
    try:
        run(2800)
    except RuntimeError as error:
        assert str(error) == "download differs from encrypted backup"
    else:
        raise AssertionError("partial update accepted")
    db.close()
    path.write_bytes(before)
    db = sqlite3.connect(path)
    store.fail = False
    assert run(2800) == "published"
    writes = store.puts
    db.execute("UPDATE subscriptions SET device_limit=10")
    db.commit()
    assert run(2801) == "published" and store.puts == writes+3
    db.execute("DELETE FROM subscriptions")
    db.commit()
    assert run(2802) == "published" and set(store.data) == {scope,status_key}
    assert not (folder/"registry-backup"/sub).exists()
    assert json.loads((base/"snapshot-downloads.json").read_bytes()) == {}
    db.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        verify(Path(sys.argv[1]).resolve(), Path(sys.argv[2]), Path(work))
    print("PASS retry, renewal without re-upload, changed and retired scopes")
