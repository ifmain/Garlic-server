//! Opaque, per-installation credentials for independently pinned HTTPS proxy endpoints.
//! Only the live authoritative registry may issue or verify a grant. Neither a
//! subscription snapshot nor a restored backup is a live authorization source.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{Connection, TransactionBehavior, params};
use sha2::{Digest, Sha256};

const SCHEMA: &str = include_str!("http_reserve.sql");
/// Sign domain || installation_key || raw nonce || expiry || audience bytes.
pub const PROOF_DOMAIN: &[u8] = b"Garlic personal HTTPS reserve v1\0";
pub const PROOF_SECS: i64 = 45;
pub const LEASE_SECS: i64 = 120;
pub const BASIC_USERNAME: &str = "garlic-reserve";
const TOKEN_PREFIX: &str = "garlic-http1_";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    #[error("invalid HTTPS reserve audience")]
    InvalidAudience,
    #[error("invalid HTTPS reserve authorization")]
    Denied,
    #[error("secure random source unavailable")]
    Random,
    #[error("invalid system time")]
    Clock,
}

/// Public device attestation, authenticated by issue() and never trusted by shape alone.
pub struct Proof {
    pub installation_key: [u8; 32],
    pub nonce: [u8; 32],
    pub expires_at: i64,
    pub signature: [u8; 64],
}

/// Intentionally not Debug, Display, Clone or Serialize: reveal only to the
/// authenticated installation, in one TLS response with Cache-Control: no-store.
pub struct Grant {
    password: String,
    pub expires_at: i64,
}
impl Grant {
    pub fn password_for_tls_response(&self) -> &str {
        &self.password
    }
}

pub fn install_schema(db: &Connection) -> Result<(), Error> {
    db.execute_batch(SCHEMA)?;
    Ok(())
}

fn checked(audience: &str) -> Result<(), Error> {
    if audience.is_empty()
        || audience.len() > 96
        || !audience.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'/' | b'-' | b'_' | b'.')
        })
    {
        return Err(Error::InvalidAudience);
    }
    Ok(())
}

// The caller must take audience from operator configuration, not from Host or
// a free-form endpoint supplied by an app or another proxy. Issuer and verifier
// must share the same unique audience for this deployment.
pub fn signing_bytes(audience: &str, proof: &Proof) -> Result<Vec<u8>, Error> {
    checked(audience)?;
    Ok([
        PROOF_DOMAIN,
        &proof.installation_key,
        &proof.nonce,
        &proof.expires_at.to_be_bytes(),
        audience.as_bytes(),
    ]
    .concat())
}

/// Operator-only: opt in an active paired installation to one audience.
/// The caller is responsible for authenticating operators and for plan policy.
pub fn allow_access(
    db: &Connection,
    installation: &[u8; 32],
    audience: &str,
) -> Result<(), Error> {
    checked(audience)?;
    db.pragma_update(None, "foreign_keys", true)?;
    let n = db.execute(
        "INSERT INTO http_reserve_access(installation_key,audience)
         SELECT installation_key,?2 FROM devices WHERE installation_key=?1 AND revoked_at IS NULL
         ON CONFLICT(installation_key,audience) DO UPDATE SET audience=excluded.audience",
        params![installation, audience],
    )?;
    if n != 1 {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Operator-only: invalidate this audience immediately for new authentication.
/// Leaving nonce records until expiry prevents reuse after rapid re-authorization.
pub fn revoke_access(
    db: &Connection,
    installation: &[u8; 32],
    audience: &str,
) -> Result<(), Error> {
    checked(audience)?;
    db.pragma_update(None, "foreign_keys", true)?;
    db.execute(
        "DELETE FROM http_reserve_access WHERE installation_key=?1 AND audience=?2",
        params![installation, audience],
    )?;
    Ok(())
}

fn time(db: &Connection) -> Result<i64, Error> {
    let now: i64 = db.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    if now <= 0 {
        return Err(Error::Clock);
    }
    Ok(now)
}

/// Verify installation possession, freshness, explicit eligibility, and
/// consume the signed nonce atomically with issuing one short-lived credential.
pub fn issue(db: &mut Connection, audience: &str, proof: &Proof) -> Result<Grant, Error> {
    issue_at(db, audience, proof, None)
}

fn issue_at(
    db: &mut Connection,
    audience: &str,
    proof: &Proof,
    test_clock: Option<i64>,
) -> Result<Grant, Error> {
    let bytes = signing_bytes(audience, proof)?;
    let key = VerifyingKey::from_bytes(&proof.installation_key).map_err(|_| Error::Denied)?;
    key.verify_strict(&bytes, &Signature::from_bytes(&proof.signature))
        .map_err(|_| Error::Denied)?;

    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|_| Error::Random)?;
    let hash = Sha256::digest(secret);
    let nonce_hash = Sha256::digest(proof.nonce);
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now = match test_clock {
        Some(now) => now,
        None => time(&tx)?,
    };
    if proof.expires_at <= now || proof.expires_at > now.checked_add(PROOF_SECS).ok_or(Error::Clock)? {
        return Err(Error::Denied);
    }
    let eligible: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1
          FROM http_reserve_access a JOIN devices d USING(installation_key)
          WHERE a.installation_key=?1 AND a.audience=?2 AND d.revoked_at IS NULL)",
        params![proof.installation_key, audience],
        |r| r.get(0),
    )?;
    if !eligible {
        return Err(Error::Denied);
    }
    tx.execute("DELETE FROM http_reserve_nonces WHERE expires_at<=?1", [now])?;
    if tx.execute(
        "INSERT INTO http_reserve_nonces VALUES (?1,?2,?3)
         ON CONFLICT(installation_key,nonce_hash) DO NOTHING",
        params![proof.installation_key, nonce_hash.as_slice(), proof.expires_at],
    )? != 1 {
        return Err(Error::Denied);
    }
    let expires_at = now.checked_add(LEASE_SECS).ok_or(Error::Clock)?;
    tx.execute(
        "INSERT INTO http_reserve_grants
         (installation_key,audience,credential_hash,issued_at,expires_at)
         VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(installation_key,audience) DO UPDATE
         SET credential_hash=excluded.credential_hash,issued_at=excluded.issued_at,expires_at=excluded.expires_at",
        params![proof.installation_key, audience, hash.as_slice(), now, expires_at],
    )?;
    tx.commit()?;
    Ok(Grant {
        password: format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(secret)),
        expires_at,
    })
}

/// Authenticate a Basic credential received on a pinned TLS listener, using
/// that listener's configured audience and the current authority. Callers must
/// fail closed on errors and terminate established tunnels if periodic
/// revalidation fails or the grant expires.
pub fn verify_basic(
    db: &Connection,
    audience: &str,
    username: &str,
    credential: &str,
) -> Result<bool, Error> {
    verify_at(db, audience, username, credential, None)
}

fn verify_at(
    db: &Connection,
    audience: &str,
    username: &str,
    credential: &str,
    test_clock: Option<i64>,
) -> Result<bool, Error> {
    checked(audience)?;
    let Some(encoded) = credential.strip_prefix(TOKEN_PREFIX) else {
        return Ok(false);
    };
    if username != BASIC_USERNAME || encoded.len() != 43 {
        return Ok(false);
    }
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(encoded) else {
        return Ok(false);
    };
    if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != encoded {
        return Ok(false);
    }
    let hash = Sha256::digest(&bytes);
    let now = match test_clock {
        Some(now) => now,
        None => time(db)?,
    };
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM http_reserve_grants g
         JOIN http_reserve_access a USING(installation_key,audience)
         JOIN devices d USING(installation_key)
         WHERE g.credential_hash=?1 AND g.audience=?2
           AND g.issued_at<=?3 AND g.expires_at>?3 AND d.revoked_at IS NULL)",
        params![hash.as_slice(), audience, now],
        |r| r.get(0),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const NOW: i64 = 1_800_000_000;
    const A: &str = "fixture-a/http";
    const B: &str = "fixture-b/http";

    fn setup() -> (Connection, SigningKey, SigningKey) {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::SCHEMA).unwrap();
        install_schema(&db).unwrap();
        db.execute_batch("INSERT INTO subscriptions VALUES ('s','Group',5)")
            .unwrap();
        let a = SigningKey::from_bytes(&[1; 32]);
        let b = SigningKey::from_bytes(&[2; 32]);
        for key in [&a, &b] {
            db.execute(
                "INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at)
                 VALUES (?1,'s','fixture',0)",
                [key.verifying_key().to_bytes()],
            )
            .unwrap();
        }
        (db, a, b)
    }

    fn proof(key: &SigningKey, audience: &str, nonce: u8, expiry: i64) -> Proof {
        let mut p = Proof {
            installation_key: key.verifying_key().to_bytes(),
            nonce: [nonce; 32],
            expires_at: expiry,
            signature: [0; 64],
        };
        p.signature = key.sign(&signing_bytes(audience, &p).unwrap()).to_bytes();
        p
    }

    fn verified(db: &Connection, audience: &str, grant: &Grant, time: i64) -> bool {
        verify_at(db, audience, BASIC_USERNAME, grant.password_for_tls_response(), Some(time)).unwrap()
    }

    #[test]
    fn only_eligible_devices_with_current_signed_audience_get_a_grant() {
        let (mut db, a, b) = setup();
        let ak = a.verifying_key().to_bytes();
        assert!(matches!(issue_at(&mut db, A, &proof(&a, A, 3, NOW + 10), Some(NOW)), Err(Error::Denied)));
        allow_access(&db, &ak, A).unwrap();
        allow_access(&db, &ak, B).unwrap();
        assert!(issue_at(&mut db, A, &proof(&b, A, 3, NOW + 10), Some(NOW)).is_err());
        assert!(issue_at(&mut db, A, &proof(&a, B, 3, NOW + 10), Some(NOW)).is_err());
        let mut forged = proof(&b, A, 3, NOW + 10);
        forged.installation_key = ak;
        assert!(issue_at(&mut db, A, &forged, Some(NOW)).is_err());
        for expires in [NOW, NOW + PROOF_SECS + 1] {
            assert!(issue_at(&mut db, A, &proof(&a, A, 3, expires), Some(NOW)).is_err());
        }
        let p = proof(&a, A, 3, NOW + 10);
        let grant = issue_at(&mut db, A, &p, Some(NOW)).unwrap();
        assert!(verified(&db, A, &grant, NOW));
        assert!(!verified(&db, B, &grant, NOW));
        assert!(!verify_at(&db, A, "another-user", grant.password_for_tls_response(), Some(NOW)).unwrap());
        assert!(issue_at(&mut db, A, &p, Some(NOW)).is_err());
        assert!(verified(&db, A, &grant, NOW));
        let stored: Vec<u8> = db.query_row("SELECT credential_hash FROM http_reserve_grants", [], |r| r.get(0)).unwrap();
        let raw = URL_SAFE_NO_PAD.decode(grant.password_for_tls_response().strip_prefix(TOKEN_PREFIX).unwrap()).unwrap();
        assert_ne!(stored, raw);
        assert_eq!(stored, Sha256::digest(raw).as_slice());
        assert!(verified(&db, A, &grant, NOW + LEASE_SECS - 1));
        assert!(!verified(&db, A, &grant, NOW + LEASE_SECS));
        assert!(!verified(&db, A, &grant, NOW - 1));
    }

    #[test]
    fn scoped_revoke_does_not_allow_replay_or_affect_adjacent_grants() {
        let (mut db, a, b) = setup();
        let ak = a.verifying_key().to_bytes();
        let bk = b.verifying_key().to_bytes();
        allow_access(&db, &ak, A).unwrap();
        allow_access(&db, &ak, B).unwrap();
        allow_access(&db, &bk, A).unwrap();
        let p = proof(&a, A, 4, NOW + 10);
        let first = issue_at(&mut db, A, &p, Some(NOW)).unwrap();
        let same_audience = issue_at(&mut db, A, &proof(&b, A, 4, NOW + 10), Some(NOW)).unwrap();
        let another = issue_at(&mut db, B, &proof(&a, B, 5, NOW + 10), Some(NOW)).unwrap();
        revoke_access(&db, &ak, A).unwrap();
        assert!(!verified(&db, A, &first, NOW));
        assert!(verified(&db, A, &same_audience, NOW));
        assert!(verified(&db, B, &another, NOW));
        assert!(issue_at(&mut db, A, &proof(&a, A, 6, NOW + 10), Some(NOW)).is_err());
        allow_access(&db, &ak, A).unwrap();
        assert!(!verified(&db, A, &first, NOW));
        assert!(issue_at(&mut db, A, &p, Some(NOW)).is_err());
        let fresh = issue_at(&mut db, A, &proof(&a, A, 7, NOW + 10), Some(NOW)).unwrap();
        let rotated = issue_at(&mut db, A, &proof(&a, A, 8, NOW + 10), Some(NOW)).unwrap();
        assert!(!verified(&db, A, &fresh, NOW));
        assert!(verified(&db, A, &rotated, NOW));
        db.execute("UPDATE devices SET revoked_at=1 WHERE installation_key=?1", [ak]).unwrap();
        assert!(!verified(&db, A, &rotated, NOW));
        assert!(!verified(&db, B, &another, NOW));
        assert!(verified(&db, A, &same_audience, NOW));
        assert!(allow_access(&db, &ak, A).is_err());
        assert!(issue_at(&mut db, A, &proof(&a, A, 9, NOW + 10), Some(NOW)).is_err());
    }
}
