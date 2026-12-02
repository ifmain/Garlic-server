"""Import approved legacy account IDs into a local SQLite registry, atomically."""
import argparse
import json
import sqlite3
import uuid
from pathlib import Path


def migrate(db, accounts, groups):
    names = {row["username"]: row for row in accounts}
    if len(names) != len(accounts):
        raise ValueError("Duplicate account name")
    db.execute("PRAGMA foreign_keys = ON")
    with db:
        db.execute("BEGIN IMMEDIATE")
        for label, limit, aliases in groups:
            owner = uuid.UUID(names[aliases[0]]["id"])
            group_id = str(uuid.uuid5(owner, "garlic.subscription"))
            db.execute("INSERT INTO subscriptions VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING",
                       (group_id, label, limit))
            for name in aliases:
                row = names[name]
                if not row["enabled"]:
                    raise ValueError(f"Disabled legacy account: {name}")
                account_id = str(uuid.UUID(row["id"]))
                db.execute("INSERT INTO account_aliases VALUES (?, ?, ?) "
                           "ON CONFLICT(legacy_user_id) DO NOTHING", (account_id, group_id, name))
                existing = db.execute("SELECT subscription_id FROM account_aliases "
                                      "WHERE legacy_user_id = ?", (account_id,)).fetchone()
                if existing != (group_id,):
                    raise ValueError(f"Conflicting membership: {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("accounts", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--groups", type=Path, required=True, help="Local JSON array of [subscription name, limit or null, alias names]")
    args = parser.parse_args()
    accounts = list(json.loads(args.accounts.read_bytes())["users"].values())
    with sqlite3.connect(args.registry) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='subscriptions'").fetchone():
            db.executescript("BEGIN;\n" + (Path(__file__).resolve().parents[1] / "src/schema.sql").read_text() + "\nCOMMIT;")
        migrate(db, accounts, json.loads(args.groups.read_bytes()))
