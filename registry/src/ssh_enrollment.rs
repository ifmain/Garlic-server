// Local coordinator only: the issuer, not the enrolling device, selects the exit.
// Transcript = ASCII domain (including trailing NUL), installation public key (32),
// SSH public key (32), challenge (32), then the exact UTF-8 bytes of the exit.
// Both independent Ed25519 keys sign that same transcript.
use super::{Result, SCHEMA, assign_into, policy};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{Connection, TransactionBehavior, params};
pub(super) const ENROLLMENT: &str = "CREATE TABLE IF NOT EXISTS managed_ssh_enrollment (
 installation_key BLOB PRIMARY KEY REFERENCES devices(installation_key),
 nonce BLOB NOT NULL CHECK(length(nonce)=32), exit_id TEXT NOT NULL, expires_at INTEGER NOT NULL
) STRICT;";
fn transcript(id: &[u8; 32], key: &[u8; 32], nonce: &[u8; 32], exit: &str) -> Vec<u8> {
    [
        b"garlic:managed-ssh-enrollment:v1\0".as_slice(),
        id,
        key,
        nonce,
        exit.as_bytes(),
    ]
    .concat()
}
pub fn issue(db: &mut Connection, id: &[u8; 32], exit: &str) -> Result<[u8; 32]> {
    issue_checked(db, id, exit, None)
}

pub fn issue_for_owner(db: &mut Connection, owner: &str, id: &[u8; 32], exit: &str) -> Result<[u8; 32]> {
    issue_checked(db, id, exit, Some(owner))
}

fn check_owner(db: &Connection, id: &[u8;32], owner: Option<&str>) -> Result<()> {
    if let Some(owner) = owner {
        let owned: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices d JOIN account_aliases a USING(subscription_id)
                           WHERE a.legacy_user_id=?1 AND d.installation_key=?2 AND d.revoked_at IS NULL)",
            params![owner, id], |r| r.get(0),
        )?;
        if !owned { return Err("device binding unavailable".into()); }
    }
    Ok(())
}

fn issue_checked(db: &mut Connection, id: &[u8; 32], exit: &str, owner: Option<&str>) -> Result<[u8; 32]> {
    if !policy::valid_exit(exit) {
        return Err("invalid exit".into());
    }
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    tx.execute_batch(ENROLLMENT)?;
    check_owner(&tx, id, owner)?;
    if !policy::approved(&tx,id,exit)? {
        return Err("installation has no approved SSH targets for this exit".into());
    }
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| "secure randomness unavailable")?;
    let n=tx.execute("INSERT INTO managed_ssh_enrollment(installation_key,nonce,exit_id,expires_at)
       SELECT installation_key,?2,?3,unixepoch()+120 FROM devices WHERE installation_key=?1 AND revoked_at IS NULL
       ON CONFLICT(installation_key) DO UPDATE SET nonce=excluded.nonce,exit_id=excluded.exit_id,expires_at=excluded.expires_at",
       params![id,nonce,exit])?;
    if n != 1 {
        return Err("installation is not active".into());
    }
    tx.commit()?;
    Ok(nonce)
}
pub fn redeem(
    db: &mut Connection, id: &[u8; 32], key: &[u8; 32], nonce: &[u8; 32],
    exit: &str, id_sig: &[u8; 64], key_sig: &[u8; 64],
) -> Result<()> {
    redeem_checked(db, id, key, nonce, exit, id_sig, key_sig, None)
}

pub fn redeem_for_owner(
    db: &mut Connection, owner: &str, id: &[u8; 32], key: &[u8; 32], nonce: &[u8; 32],
    exit: &str, id_sig: &[u8; 64], key_sig: &[u8; 64],
) -> Result<()> {
    redeem_checked(db, id, key, nonce, exit, id_sig, key_sig, Some(owner))
}

fn redeem_checked(
    db: &mut Connection, id: &[u8; 32], key: &[u8; 32], nonce: &[u8; 32],
    exit: &str, id_sig: &[u8; 64], key_sig: &[u8; 64], owner: Option<&str>,
) -> Result<()> {
    if id == key || !policy::valid_exit(exit) {
        return Err("invalid enrollment binding".into());
    }
    let bytes = transcript(id, key, nonce, exit);
    for (pk, sig) in [(id, id_sig), (key, key_sig)] {
        VerifyingKey::from_bytes(pk)?.verify_strict(&bytes, &Signature::from_bytes(sig))?;
    }
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    check_owner(&tx, id, owner)?;
    if tx.execute("DELETE FROM managed_ssh_enrollment WHERE installation_key=?1 AND nonce=?2 AND exit_id=?3 AND expires_at>unixepoch()",params![id,nonce,exit])?!=1{
        return Err("expired, missing or consumed enrollment".into())
    }
    assign_into(&tx, id, key, exit)?;
    tx.commit()?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn constrained_one_time_enrollment() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::SCHEMA)?;
        db.execute_batch("INSERT INTO subscriptions VALUES ('s','s',3)")?;
        let a = SigningKey::from_bytes(&[1; 32]);
        let b = SigningKey::from_bytes(&[2; 32]);
        let id = a.verifying_key().to_bytes();
        let key = b.verifying_key().to_bytes();
        db.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at) VALUES (?1,'s','device',0)",[id])?;
        let signed = |nonce, exit: &str| {
            let bytes = transcript(&id, &key, nonce, exit);
            (a.sign(&bytes).to_bytes(), b.sign(&bytes).to_bytes())
        };
        assert!(issue(&mut db, &key, "a").is_err());
        assert!(issue(&mut db, &id, "a").is_err());
        policy::set_targets(&mut db, &id, "a", &["192.0.2.7:443".into()])?;
        policy::set_targets(&mut db, &id, "b", &["192.0.2.9:443".into()])?;
        let n = issue(&mut db, &id, "a")?;
        let (s, k) = signed(&n, "b");
        assert!(redeem(&mut db, &id, &key, &n, "b", &s, &k).is_err());
        let (s, k) = signed(&n, "a");
        assert!(redeem(&mut db, &id, &key, &n, "a", &s, &s).is_err());
        assert!(super::super::keys(&db, "a")?.is_empty());
        redeem(&mut db, &id, &key, &n, "a", &s, &k)?;
        assert!(redeem(&mut db, &id, &key, &n, "a", &s, &k).is_err());
        assert_eq!(super::super::keys(&db, "a")?, vec![key.to_vec()]);
        let n = issue(&mut db, &id, "b")?;
        let (s, k) = signed(&n, "b");
        db.execute_batch("UPDATE managed_ssh_enrollment SET expires_at=unixepoch()")?;
        assert!(redeem(&mut db, &id, &key, &n, "b", &s, &k).is_err());
        let n = issue(&mut db, &id, "b")?;
        let (s, k) = signed(&n, "b");
        db.execute_batch("UPDATE devices SET revoked_at=unixepoch()")?;
        assert!(redeem(&mut db, &id, &key, &n, "b", &s, &k).is_err());
        assert!(super::super::keys(&db, "a")?.is_empty());
        Ok(())
    }
}
