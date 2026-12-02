use garlic_registry::export::decode_hex;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::error::Error;

const SCHEMA: &str = include_str!("../device_ssh.sql");
type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

fn assign(
    db: &mut Connection,
    installation: &[u8; 32],
    public_key: &[u8; 32],
    exit: &str,
) -> Result<()> {
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    let active: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE installation_key=?1 AND revoked_at IS NULL)",
        [installation],
        |row| row.get(0),
    )?;
    if !active {
        return Err("installation is not active".into());
    }
    tx.execute(
        "INSERT INTO device_ssh_keys VALUES (?1,?2) ON CONFLICT(installation_key) DO NOTHING",
        params![installation, public_key],
    )?;
    let bound: Vec<u8> = tx.query_row(
        "SELECT public_key FROM device_ssh_keys WHERE installation_key=?1",
        [installation],
        |row| row.get(0),
    )?;
    if bound != public_key {
        return Err("installation already has another SSH key".into());
    }
    tx.execute(
        "INSERT INTO device_ssh_exits VALUES (?1,?2) ON CONFLICT DO NOTHING",
        params![installation, exit],
    )?;
    tx.commit()?;
    Ok(())
}

fn keys(db: &Connection, exit: &str) -> Result<Vec<Vec<u8>>> {
    let mut q = db.prepare(
        "SELECT public_key FROM active_ssh_exits WHERE exit_id=?1 ORDER BY installation_key",
    )?;
    Ok(q.query_map([exit], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

fn main() -> Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [op,path,id,key,exit] if op=="assign" => {
            let mut db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            assign(&mut db,&decode_hex(id)?,&decode_hex(key)?,exit)?;
        }
        [op,path,exit] if op=="authorized-keys" => {
            let db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            for public in keys(&db,exit)? {
                let mut wire=b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
                wire.extend(public);
                println!("restrict,port-forwarding,command=\"/bin/false\" ssh-ed25519 {}", STANDARD.encode(wire));
            }
        }
        _ => return Err("usage: registry-ssh assign DB INSTALLATION_HEX SSH_KEY_HEX EXIT | authorized-keys DB EXIT".into())
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_bindings_and_revocation() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(garlic_registry::SCHEMA)?;
        db.execute_batch("INSERT INTO subscriptions VALUES ('s','s',5)")?;
        for id in [1u8, 2] {
            db.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at) VALUES (?1,'s','device',0)", [[id;32]])?;
        }
        assign(&mut db, &[1; 32], &[3; 32], "a")?;
        assign(&mut db, &[1; 32], &[3; 32], "a")?;
        assert!(assign(&mut db, &[2; 32], &[3; 32], "a").is_err());
        assert!(assign(&mut db, &[1; 32], &[4; 32], "b").is_err());
        assign(&mut db, &[2; 32], &[4; 32], "a")?;
        assign(&mut db, &[1; 32], &[3; 32], "b")?;
        db.execute(
            "UPDATE devices SET revoked_at=1 WHERE installation_key=?1",
            [[1u8; 32]],
        )?;
        assert!(keys(&db, "b")?.is_empty());
        assert_eq!(keys(&db, "a")?, vec![vec![4u8; 32]]);
        assert!(assign(&mut db, &[1; 32], &[3; 32], "a").is_err());
        Ok(())
    }
}
