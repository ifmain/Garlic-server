pub use garlic_snapshot_wire::snapshot;
pub mod managed_ssh;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA: &str = include_str!("schema.sql");

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    #[error("pairing request expired, missing or already used")]
    InvalidChallenge,
    #[error("installation belongs to another subscription or has been revoked")]
    InvalidBinding,
    #[error("invalid device name")]
    InvalidName,
    #[error("secure random source unavailable")]
    Random,
    #[error("invalid system time")]
    Clock,
}

fn now() -> Result<i64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Clock)?
        .as_secs()
        .try_into()
        .map_err(|_| Error::Clock)
}

/// Called for a new installation after verifying possession of its private key.
/// The returned challenge is for the QR payload. Only its digest is stored.
pub fn begin_pairing(db: &Connection, installation_key: &[u8; 32]) -> Result<[u8; 32], Error> {
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).map_err(|_| Error::Random)?;
    let hash = Sha256::digest(challenge);
    let expires_at = now()? + 120;
    db.execute(
        "INSERT INTO pairing_requests(challenge_hash,installation_key,expires_at)
                VALUES (?1,?2,?3)",
        params![hash.as_slice(), installation_key, expires_at],
    )?;
    Ok(challenge)
}

/// subscription_id comes from the authorizing session, never from the QR payload.
pub fn approve_pairing(
    db: &mut Connection,
    subscription_id: &str,
    challenge: &[u8; 32],
    device_name: &str,
) -> Result<(), Error> {
    let device_name = device_name.trim();
    if device_name.is_empty()
        || device_name.len() > 128
        || device_name.chars().any(char::is_control)
    {
        return Err(Error::InvalidName);
    }
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let time = now()?;
    let hash = Sha256::digest(challenge);
    let key: Vec<u8> = tx
        .query_row(
            "SELECT installation_key FROM pairing_requests
        WHERE challenge_hash=?1 AND consumed_at IS NULL AND expires_at>?2",
            params![hash.as_slice(), time],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::InvalidChallenge)?;
    let binding: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT subscription_id,revoked_at FROM devices WHERE installation_key=?1",
            [&key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match binding {
        Some((owner, None)) if owner == subscription_id => {}
        Some(_) => return Err(Error::InvalidBinding),
        None => {
            tx.execute(
                "INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at)
                    VALUES (?1,?2,?3,?4)",
                params![key, subscription_id, "Garlic Legacy", time],
            )?;
        }
    }
    tx.execute(
        "UPDATE pairing_requests SET consumed_at=?2 WHERE challenge_hash=?1",
        params![hash.as_slice(), time],
    )?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_consumes_one_slot_and_cannot_replay_or_revive() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute("INSERT INTO subscriptions VALUES ('s','Group',1)", [])
            .unwrap();
        let first = begin_pairing(&db, &[1; 32]).unwrap();
        approve_pairing(&mut db, "s", &first, "Garlic Legacy").unwrap();
        for name in ["Phone", "Garlic Legacy", "Another name"] {
            let fresh = begin_pairing(&db, &[1; 32]).unwrap();
            approve_pairing(&mut db, "s", &fresh, name).unwrap();
            let stored: String = db.query_row("SELECT display_name FROM devices", [], |r| r.get(0)).unwrap();
            assert_eq!(stored, "Garlic Legacy");
        }
        assert!(matches!(
            approve_pairing(&mut db, "s", &first, "Phone"),
            Err(Error::InvalidChallenge)
        ));
        let second = begin_pairing(&db, &[2; 32]).unwrap();
        assert!(approve_pairing(&mut db, "s", &second, "Desktop").is_err());
        db.execute("UPDATE devices SET revoked_at=1", []).unwrap();
        approve_pairing(&mut db, "s", &second, "Desktop").unwrap();
        let stale = begin_pairing(&db, &[1; 32]).unwrap();
        assert!(matches!(
            approve_pairing(&mut db, "s", &stale, "Phone"),
            Err(Error::InvalidBinding)
        ));
    }
}
pub mod export;
pub mod maintenance;
pub mod recovery;
pub mod http_reserve;
