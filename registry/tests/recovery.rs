use age::x25519;
use ed25519_dalek::SigningKey;
use garlic_registry::{SCHEMA, recovery};
use rusqlite::Connection;
use uuid::Uuid;

#[test]
fn recover_committed_wal_and_revocation_without_cloud() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("live.sqlite");
    let mut db = Connection::open(&source).unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db.execute_batch(include_str!("../src/device_ssh.sql"))
        .unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        INSERT INTO subscriptions VALUES('s','fixture',NULL);
        INSERT INTO account_aliases VALUES('old','s','desktop');
        INSERT INTO devices VALUES(zeroblob(32),'s','revoked',20,NULL,40);
        INSERT INTO device_ssh_keys VALUES(zeroblob(32),randomblob(32));
        INSERT INTO device_ssh_exits VALUES(zeroblob(32),'exit');
        INSERT INTO pairing_requests VALUES(zeroblob(32),zeroblob(32),100,95);",
    )
    .unwrap();
    garlic_registry::maintenance::set(&mut db, "w3.cs2u.ru", true).unwrap();
    garlic_registry::maintenance::set(&mut db, "T2", true).unwrap();
    let other = Connection::open(source).unwrap();
    other
        .execute_batch(
            "BEGIN IMMEDIATE; INSERT INTO subscriptions VALUES('pending','uncommitted',2);",
        )
        .unwrap();
    let key = x25519::Identity::generate();
    let signer = SigningKey::from_bytes(&[7; 32]);
    let scope = Uuid::from_bytes([6; 16]);
    let blob = recovery::encrypted_database(&mut db, scope, &key.to_public(), &signer).unwrap();
    let target = dir.path().join("recovered.sqlite");
    assert!(
        recovery::restore(
            &blob,
            scope,
            &signer.verifying_key(),
            &x25519::Identity::generate(),
            &target
        )
        .is_err()
    );
    assert!(!target.exists());
    recovery::restore(&blob, scope, &signer.verifying_key(), &key, &target).unwrap();
    assert!(recovery::restore(&blob, scope, &signer.verifying_key(), &key, &target).is_err());
    let mut recovered = Connection::open(target).unwrap();
    assert_eq!(garlic_registry::maintenance::nodes(&recovered).unwrap(), ["t2"]);
    garlic_registry::maintenance::set(&mut recovered, "194.87.111.169", false).unwrap();
    assert!(garlic_registry::maintenance::nodes(&recovered).unwrap().is_empty());
    for (sql, expected) in [
        (
            "SELECT count(*) FROM subscriptions WHERE device_limit IS NULL",
            1,
        ),
        ("SELECT count(*) FROM subscriptions", 1),
        (
            "SELECT count(*) FROM account_aliases WHERE legacy_user_id='old'",
            1,
        ),
        ("SELECT count(*) FROM devices WHERE revoked_at=40", 1),
        (
            "SELECT count(*) FROM pairing_requests WHERE consumed_at=95",
            1,
        ),
        ("SELECT count(*) FROM device_ssh_exits", 1),
        ("SELECT count(*) FROM active_ssh_exits", 0),
    ] {
        assert_eq!(
            recovered
                .query_row(sql, [], |r| r.get::<_, i64>(0))
                .unwrap(),
            expected
        );
    }
}
