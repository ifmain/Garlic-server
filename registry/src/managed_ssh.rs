//! Authoritative scoped managed SSH grants; no network or private material.
use rusqlite::{Connection, TransactionBehavior, params};
use std::error::Error;

#[path = "ssh_enrollment.rs"]
mod enrollment;
#[path = "ssh_policy.rs"]
mod policy;
#[cfg(test)]
use policy::keys;

pub use enrollment::{issue, issue_for_owner, redeem, redeem_for_owner};
pub use policy::{authorized_lines, managed_match, managed_user, set_targets, valid_exit};

const SCHEMA: &str = include_str!("device_ssh.sql");
pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub fn assign(
    db: &mut Connection,
    installation: &[u8; 32],
    public_key: &[u8; 32],
    exit: &str,
) -> Result<()> {
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    assign_into(&tx, installation, public_key, exit)?;
    tx.commit()?;
    Ok(())
}

fn assign_into(
    tx: &rusqlite::Transaction<'_>,
    installation: &[u8; 32],
    public_key: &[u8; 32],
    exit: &str,
) -> Result<()> {
    if !policy::approved(tx, installation, exit)? {
        return Err("installation has no approved SSH targets for this exit".into());
    }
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
    Ok(())
}

/// Operator-only removal of one device/exit grant. A pending enrollment for
/// the same grant is invalidated in the same transaction. The installation
/// and all of its other grants remain unchanged.
pub fn revoke(db: &mut Connection, installation: &[u8; 32], exit: &str) -> Result<()> {
    if !policy::valid_exit(exit) {
        return Err("invalid exit".into());
    }
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    tx.execute_batch(enrollment::ENROLLMENT)?;
    tx.execute(
        "DELETE FROM managed_ssh_enrollment WHERE installation_key=?1 AND exit_id=?2",
        params![installation, exit],
    )?;
    tx.execute(
        "DELETE FROM managed_ssh_targets WHERE installation_key=?1 AND exit_id=?2",
        params![installation, exit],
    )?;
    tx.execute(
        "DELETE FROM device_ssh_exits WHERE installation_key=?1 AND exit_id=?2",
        params![installation, exit],
    )?;
    tx.commit()?;
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_bindings_and_revocation() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::SCHEMA)?;
        db.execute_batch("INSERT INTO subscriptions VALUES ('s','s',5)")?;
        for id in [1u8, 2] {
            db.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at) VALUES (?1,'s','device',0)", [[id;32]])?;
        }
        assert!(assign(&mut db, &[1;32], &[3;32], "a").is_err());
        assert!(enrollment::issue(&mut db, &[1;32], "a").is_err());
        for (id, exit) in [(1, "a"), (1, "b"), (2, "a")] {
            policy::set_targets(&mut db, &[id;32], exit, &["192.0.2.1:443".into()])?;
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

    #[test]
    fn legacy_grant_without_scope_does_not_authorize_and_replacement_invalidates_pending() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::SCHEMA)?;
        db.execute_batch("INSERT INTO subscriptions VALUES ('s','s',5)")?;
        let id = [31u8;32];
        db.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at)
                    VALUES (?1,'s','legacy',0)", [id])?;
        db.execute_batch(SCHEMA)?;
        db.execute("INSERT INTO device_ssh_keys VALUES (?1,?2)", params![id,[32u8;32]])?;
        db.execute("INSERT INTO device_ssh_exits VALUES (?1,'existing')", [id])?;
        assert!(policy::authorized_lines(&db,"existing")?.is_empty());
        policy::set_targets(&mut db, &id, "existing", &["192.0.2.3:443".into(), "[2001:db8::1]:123".into()])?;
        let out = policy::authorized_lines(&db,"existing")?;
        assert_eq!(out.len(), 1);
        assert!(out[0].starts_with(r#"restrict,port-forwarding,command="/bin/false","#));
        assert!(out[0].contains(r#"permitopen="192.0.2.3:443""#));
        assert!(out[0].contains(r#"permitopen="[2001:db8::1]:123""#));
        assert_eq!(out[0].matches("permitopen=").count(), 2);
        assert!(!out[0].contains("192.0.2.3:444"));
        assert!(policy::authorized_lines(&db,"other")?.is_empty());
        enrollment::issue(&mut db,&id,"existing")?;
        policy::set_targets(&mut db, &id, "existing", &["192.0.2.7:443".into()])?;
        assert_eq!(db.query_row("SELECT COUNT(*) FROM managed_ssh_enrollment",[],|r|r.get::<_,usize>(0))?, 0);
        let out = policy::authorized_lines(&db,"existing")?;
        assert!(out[0].contains("192.0.2.7:443"));
        assert!(!out[0].contains("192.0.2.3:443"));
        assert!(policy::set_targets(&mut db, &id, "existing", &["any.invalid:443".into()]).is_err());
        assert_eq!(policy::authorized_lines(&db,"existing")?, out);
        Ok(())
    }

    #[test]
    fn scoped_revoke_removes_pending_grant_only() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::SCHEMA)?;
        db.execute_batch("INSERT INTO subscriptions VALUES ('s','s',5)")?;
        for id in [1u8, 2] {
            db.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at) VALUES (?1,'s','device',0)",[[id;32]])?;
        }
        for (id, exit, target) in [
            (1,"a","192.0.2.3:443"), (2,"a","192.0.2.9:8443"), (1,"b","[2001:db8::1]:443"),
        ] {
            policy::set_targets(&mut db, &[id;32], exit, &[target.into()])?;
        }
        assign(&mut db, &[1;32], &[3;32], "a")?;
        assign(&mut db, &[2;32], &[4;32], "a")?;
        assign(&mut db, &[1;32], &[3;32], "b")?;
        enrollment::issue(&mut db, &[1;32], "a")?;
        revoke(&mut db, &[1;32], "b")?;
        let count = |db: &Connection| db.query_row("SELECT COUNT(*) FROM managed_ssh_enrollment",[],|row|row.get::<_,usize>(0));
        assert_eq!(count(&db)?, 1);
        assert!(keys(&db,"b")?.is_empty());
        revoke(&mut db, &[1;32], "a")?;
        revoke(&mut db, &[1;32], "a")?;
        assert_eq!(count(&db)?, 0);
        assert_eq!(keys(&db,"a")?, vec![vec![4u8;32]]);
        assert!(enrollment::issue(&mut db, &[1;32], "a").is_err());
        let lines = policy::authorized_lines(&db,"a")?;
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(r#"permitopen="192.0.2.9:8443""#));
        assert!(!lines[0].contains("192.0.2.3"));
        assert_eq!(db.query_row("SELECT COUNT(*) FROM managed_ssh_targets",[],|row|row.get::<_,usize>(0))?, 1);
        assert_eq!(db.query_row("SELECT COUNT(*) FROM devices WHERE revoked_at IS NULL",[],|row|row.get::<_,usize>(0))?, 2);
        Ok(())
    }
}
