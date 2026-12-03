use crate::snapshot;
use age::x25519;
pub use garlic_snapshot_wire::{decode_hex, installation_identity};
use garlic_snapshot_wire::recipient;
use ed25519_dalek::SigningKey;
use rusqlite::{Connection, Transaction};
use serde::Serialize;
use std::{collections::BTreeMap, error::Error, io};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Serialize)]
struct Alias {
    id: String,
    name: String,
}

#[derive(Serialize)]
struct Device {
    id: String,
    name: String,
    enrolled_at: i64,
    last_seen_at: Option<i64>,
    revoked_at: Option<i64>,
}

#[derive(Serialize)]
struct Group {
    id: String,
    display_name: String,
    device_limit: Option<i64>,
    aliases: Vec<Alias>,
    devices: Vec<Device>,
}

pub struct Object {
    pub scope: Uuid,
    pub ciphertext: Vec<u8>,
}

pub fn node_status(
    db: &mut Connection, scope: Uuid, admin: &x25519::Recipient, signer: &SigningKey,
) -> Result<Vec<u8>> {
    let tx = db.transaction()?;
    let issued: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let nodes = crate::maintenance::nodes(&tx)?;
    let mut recipients = vec![admin.clone()];
    {
        let mut stmt = tx.prepare("SELECT lower(hex(installation_key)) FROM devices WHERE revoked_at IS NULL ORDER BY installation_key")?;
        for id in stmt.query_map([], |row| row.get::<_, String>(0))? {
            recipients.push(recipient(&id?)?);
        }
    }
    tx.commit()?;
    let view = serde_json::json!({"kind":"node-status","issued_at":issued,"maintenance_nodes":nodes});
    snapshot::seal(scope.as_bytes(), &serde_json::to_vec(&view)?, signer, &recipients)
}

fn read_groups(tx: &Transaction<'_>) -> Result<BTreeMap<Uuid, Group>> {
    let mut groups = BTreeMap::new();
    let mut stmt = tx.prepare("SELECT id, display_name, device_limit FROM subscriptions")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let scope = Uuid::parse_str(&id)?;
        let group = Group {
            id,
            display_name: row.get(1)?,
            device_limit: row.get(2)?,
            aliases: vec![],
            devices: vec![],
        };
        if groups.insert(scope, group).is_some() {
            return Err(io::Error::other("duplicate subscription scope").into());
        }
    }
    let mut stmt = tx.prepare("SELECT subscription_id, legacy_user_id, display_name FROM account_aliases ORDER BY legacy_user_id")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let scope = Uuid::parse_str(row.get_ref(0)?.as_str()?)?;
        groups
            .get_mut(&scope)
            .ok_or("orphan alias")?
            .aliases
            .push(Alias {
                id: row.get(1)?,
                name: row.get(2)?,
            });
    }
    let mut stmt = tx.prepare("SELECT subscription_id, lower(hex(installation_key)), display_name, enrolled_at, last_seen_at, revoked_at FROM devices ORDER BY installation_key")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let scope = Uuid::parse_str(row.get_ref(0)?.as_str()?)?;
        groups
            .get_mut(&scope)
            .ok_or("orphan device")?
            .devices
            .push(Device {
                id: row.get(1)?,
                name: row.get(2)?,
                enrolled_at: row.get(3)?,
                last_seen_at: row.get(4)?,
                revoked_at: row.get(5)?,
            });
    }
    Ok(groups)
}

pub fn objects(
    db: &mut Connection,
    admin_scope: Uuid,
    admin: &x25519::Recipient,
    signer: &SigningKey,
) -> Result<Vec<Object>> {
    let tx = db.transaction()?;
    let issued: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let groups = read_groups(&tx)?;
    let maintenance = crate::maintenance::nodes(&tx)?;
    tx.commit()?;
    if groups.contains_key(&admin_scope) {
        return Err("administrator scope collides with subscription".into());
    }
    let mut result = Vec::with_capacity(groups.len() + 1);
    let aggregate =
        serde_json::json!({"issued_at":issued,"maintenance_nodes":maintenance,"subscriptions":groups.values().collect::<Vec<_>>()});
    result.push(Object {
        scope: admin_scope,
        ciphertext: snapshot::seal(
            admin_scope.as_bytes(),
            &serde_json::to_vec(&aggregate)?,
            signer,
            std::slice::from_ref(admin),
        )?,
    });
    for (scope, group) in groups {
        let active = group
            .devices
            .iter()
            .filter(|d| d.revoked_at.is_none())
            .collect::<Vec<_>>();
        let mut recipients = vec![admin.clone()];
        for device in &active {
            recipients.push(recipient(&device.id)?);
        }
        let view = serde_json::json!({"issued_at":issued,"maintenance_nodes":maintenance,"id":group.id,"display_name":group.display_name,"device_limit":group.device_limit,"active_devices":active.len(),"devices":active});
        result.push(Object {
            scope,
            ciphertext: snapshot::seal(
                scope.as_bytes(),
                &serde_json::to_vec(&view)?,
                signer,
                &recipients,
            )?,
        });
    }
    Ok(result)
}
