use age::x25519;
use ed25519_dalek::SigningKey;
use garlic_registry::{SCHEMA, export, snapshot};
use rusqlite::{Connection, params};
use serde_json::Value;
use uuid::Uuid;

#[test]
fn export_filters_subscriptions_and_excludes_revoked_recipients() {
    let signer = SigningKey::from_bytes(&[8; 32]);
    let owner = x25519::Identity::generate();
    let admin = Uuid::from_u128(99);
    let groups = [Uuid::from_u128(1), Uuid::from_u128(2)];
    let phones = [
        SigningKey::from_bytes(&[1; 32]),
        SigningKey::from_bytes(&[2; 32]),
    ];
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    for (i, (group, phone)) in groups.iter().zip(&phones).enumerate() {
        db.execute(
            "INSERT INTO subscriptions VALUES(?1,?2,?3)",
            params![
                group.to_string(),
                format!("group-{i}"),
                if i == 0 { Some(5) } else { None }
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO account_aliases VALUES(?1,?2,?3)",
            params![
                format!("alias-{i}"),
                group.to_string(),
                format!("legacy-{i}")
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO devices VALUES(?1,?2,?3,1,2,NULL)",
            params![
                phone.verifying_key().as_bytes(),
                group.to_string(),
                format!("phone-{i}")
            ],
        )
        .unwrap();
    }
    let identities = phones
        .each_ref()
        .map(|s| export::installation_identity(s).unwrap());
    for revoked in [false, true] {
        if revoked {
            garlic_registry::maintenance::set(&mut db, "s3", true).unwrap();
            db.execute(
                "UPDATE devices SET revoked_at=3 WHERE subscription_id=?1",
                [groups[0].to_string()],
            )
            .unwrap();
        }
        let objects = export::objects(&mut db, admin, &owner.to_public(), &signer).unwrap();
        assert_eq!(objects.len(), 3);
        for object in objects {
            let open = |identity: &x25519::Identity| {
                snapshot::open(
                    object.scope.as_bytes(),
                    &object.ciphertext,
                    &signer.verifying_key(),
                    identity,
                )
            };
            let data: Value = serde_json::from_slice(&open(&owner).unwrap()).unwrap();
            let expected = if revoked { serde_json::json!(["s3"]) } else { serde_json::json!([]) };
            assert_eq!(data["maintenance_nodes"], expected);
            if object.scope == admin {
                assert!(identities.iter().all(|key| open(key).is_err()));
                assert_eq!(data["subscriptions"].as_array().unwrap().len(), 2);
                assert_eq!(data["subscriptions"][0]["aliases"][0]["name"], "legacy-0");
                assert_eq!(data["subscriptions"][1]["device_limit"], Value::Null);
                assert_eq!(
                    data["subscriptions"][0]["devices"][0]["revoked_at"].as_i64(),
                    revoked.then_some(3)
                );
            } else {
                let i = groups.iter().position(|g| *g == object.scope).unwrap();
                assert!(data.get("aliases").is_none());
                assert_eq!(data["display_name"], format!("group-{i}"));
                assert!(open(&identities[1 - i]).is_err());
                if i == 0 && revoked {
                    assert!(open(&identities[i]).is_err());
                    assert_eq!(data["active_devices"], 0);
                } else {
                    assert!(open(&identities[i]).is_ok());
                    assert_eq!(data["devices"][0]["name"], format!("phone-{i}"));
                    assert_eq!(data["devices"][0]["last_seen_at"], 2);
                }
            }
        }
    }
    assert!(export::objects(&mut db, groups[0], &owner.to_public(), &signer).is_err());
}
