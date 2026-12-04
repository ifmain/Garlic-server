use crate::http::{bearer, blocking, Failure, Shared};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use garlic_relay_session::SessionError;
use ring::signature::{UnparsedPublicKey, ED25519};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

// The device signs the domain followed by its public key (32), a fresh random
// nonce (32) and expiration in Unix seconds (8, big endian). The QR contains no
// subscription credential. Its holder must already be signed in to approve it.
use garlic_relay_data::subscription_pairing::{DOMAIN, BODY, LIFETIME_SECS, PREFIX};

const LEASE_PREFIX: &str = "garlic:lease:v1:";
const LEASE_DOMAIN: &[u8] = b"Garlic subscription lease v1\0";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    code: String,
    name: String,
}

struct Proof {
    key: [u8; 32],
    platform_name: Option<&'static str>,
    name_prefix: [u8; 48],
    name_digest: [u8; 16],
    nonce_hash: [u8; 32],
    expires: i64,
}

impl Proof {
    fn confirmed_name<'a>(&self, name: &'a str) -> Option<&'a str> {
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) { return None; }
        let digest = Sha256::new().chain_update(b"Garlic device name v1\0").chain_update(self.name_prefix).chain_update(name.as_bytes()).finalize();
        (digest[..16] == self.name_digest).then_some(name)
    }
}

fn verify(code: &str, prefix: &str, domain: &[u8]) -> Option<Proof> {
    let encoded = code.strip_prefix(prefix)?;
    if encoded.len() != 182 {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    if bytes.len() != BODY + 64 {
        return None;
    }
    let key: [u8; 32] = bytes[..32].try_into().ok()?;
    let message = [domain, &bytes[..BODY]].concat();
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&message, &bytes[BODY..])
        .ok()?;
    Some(Proof {
        key,
        name_prefix: bytes[..48].try_into().ok()?,
        name_digest: bytes[48..64].try_into().ok()?,
        platform_name: match &bytes[32..44] {
            b"GarlicOS:and" => Some("Garlic для Android"),
            b"GarlicOS:win" => Some("Garlic для Windows"),
            _ => None,
        },
        nonce_hash: Sha256::digest(&bytes[32..64]).into(),
        expires: i64::from_be_bytes(bytes[64..72].try_into().ok()?),
    })
}

pub(crate) async fn approve(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<Approval>,
) -> Result<Json<Value>, Failure> {
    let token = bearer(&headers)?.to_owned();
    if token.starts_with("gp_") {
        return Err(Failure(StatusCode::FORBIDDEN, "subscription_key_required".into()));
    }
    let name = input.name.trim().to_owned();
    if name.is_empty()
        || name.len() > 128
        || name.chars().any(char::is_control)
        || input.code.len() > 256
    {
        return Err(Failure(StatusCode::BAD_REQUEST, "invalid_pairing".into()));
    }
    if let Some(remote) = &app.authority {
        return Ok(Json(
            remote
                .request("v1/subscription/pair/approve", &token, Some(json!(input)))
                .await?,
        ));
    }
    let result = blocking(move || {
        let (user, _) = app.accounts.user(&token)?;
        let Some(proof) = verify(&input.code, PREFIX, DOMAIN) else { return Ok(Err((StatusCode::BAD_REQUEST, "invalid_pairing"))); };
        enroll(user.id, proof, &name)
    }).await?;
    result.map_err(|(status, message)| Failure(status, message.into()))?;
    Ok(Json(json!({"approved":true})))
}

type Enrollment = Result<[u8; 32], (StatusCode, &'static str)>;

fn enroll(user: Uuid, proof: Proof, name: &str) -> Result<Enrollment, SessionError> {
    let Some(path) = std::env::var_os("GARLIC_SUBSCRIPTION_DB") else { return Ok(Err((StatusCode::NOT_FOUND, "subscription_unavailable"))); };
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    if proof.expires <= now || proof.expires > now + LIFETIME_SECS {
        return Ok(Err((StatusCode::BAD_REQUEST, "invalid_pairing_expiry")));
    }
    let owner: Option<String> = tx.query_row(
        "SELECT subscription_id FROM account_aliases WHERE legacy_user_id=?1", [user.to_string()], |r| r.get(0)).optional()?;
    let Some(owner) = owner else { return Ok(Err((StatusCode::NOT_FOUND, "subscription_unavailable"))); };
    tx.execute("DELETE FROM pairing_requests WHERE expires_at<=?1", [now])?;
    if tx.execute("INSERT INTO pairing_requests(challenge_hash,installation_key,expires_at,consumed_at) VALUES(?1,?2,?3,?4) ON CONFLICT(challenge_hash) DO NOTHING",
        params![proof.nonce_hash, proof.key, proof.expires, now])? == 0 {
        return Ok(Err((StatusCode::CONFLICT, "pairing_already_used")));
    }
    let existing: Option<(String, Option<i64>)> = tx.query_row(
        "SELECT subscription_id,revoked_at FROM devices WHERE installation_key=?1", [proof.key], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    let confirmed = proof.confirmed_name(name);
    match existing {
        Some((group, None)) if group == owner => {
            tx.execute(
                "UPDATE devices SET display_name=?1 WHERE installation_key=?2
                 AND subscription_id=?3 AND revoked_at IS NULL
                 AND ?1 IS NOT NULL AND display_name<>?1
                 AND (?4 OR display_name IN ('Garlic Legacy','Garlic для Android','Garlic для Windows'))",
                params![confirmed.or(proof.platform_name), proof.key, owner, confirmed.is_some()],
            )?;
        }
        Some(_) => return Ok(Err((StatusCode::CONFLICT, "invalid_device_binding"))),
        None => {
            let allowed: bool = tx.query_row("SELECT device_limit IS NULL OR device_limit > (SELECT count(*) FROM devices WHERE subscription_id=?1 AND revoked_at IS NULL) FROM subscriptions WHERE id=?1", [&owner], |r| r.get(0))?;
            if !allowed { return Ok(Err((StatusCode::CONFLICT, "device_limit_reached"))); }
            tx.execute("INSERT INTO devices(installation_key,subscription_id,display_name,enrolled_at) VALUES(?1,?2,?3,?4)", params![proof.key, owner, confirmed.or(proof.platform_name).unwrap_or("Garlic Legacy"), now])?;
        }
    }
    tx.commit()?;
    Ok(Ok(proof.key))
}

pub(crate) async fn enroll_for_lease(
    user: Uuid, signed: String, expected: Option<[u8; 32]>,
) -> Result<[u8; 32], Failure> {
    let (wire, name) = signed.split_once('~').unwrap_or((&signed, ""));
    let proof = verify(wire, LEASE_PREFIX, LEASE_DOMAIN)
        .ok_or_else(|| Failure(StatusCode::UNAUTHORIZED, "invalid_device_proof".into()))?;
    if expected.is_some_and(|key| key != proof.key) {
        return Err(Failure(StatusCode::FORBIDDEN, "device_not_authorized".into()));
    }
    let name = name.to_string();
    blocking(move || enroll(user, proof, &name)).await?
        .map_err(|(status, message)| Failure(status, message.into()))
}

pub(crate) fn require_active_installation(user: Uuid, key: [u8; 32]) -> Result<(), SessionError> {
    let path = std::env::var_os("GARLIC_SUBSCRIPTION_DB").ok_or("subscription registry unavailable")?;
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    let active = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices d JOIN account_aliases a ON a.subscription_id=d.subscription_id
         WHERE a.legacy_user_id=?1 AND d.installation_key=?2 AND d.revoked_at IS NULL)",
        params![user.to_string(), key], |row| row.get::<_, bool>(0),
    )?;
    if active { Ok(()) } else { Err(crate::devices::DeviceError::Revoked.into()) }
}

pub(crate) fn lease_group(user: Uuid) -> Result<Option<crate::devices::LeaseGroup>, SessionError> {
    let Some(path) = std::env::var_os("GARLIC_SUBSCRIPTION_DB") else { return Ok(None); };
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    let tx = db.transaction()?;
    let Some(scope) = tx.query_row("SELECT subscription_id FROM account_aliases WHERE legacy_user_id=?1",
        [user.to_string()], |row| row.get::<_, String>(0)).optional()? else { return Ok(None); };
    let mut users = tx.prepare("SELECT legacy_user_id FROM account_aliases WHERE subscription_id=?1")?;
    let mut active = tx.prepare("SELECT installation_key FROM devices WHERE subscription_id=?1 AND revoked_at IS NULL")?;
    let mut aliases = Vec::new();
    for row in users.query_map([&scope], |row| row.get::<_, String>(0))? {
        aliases.push(Uuid::parse_str(&row?)?);
    }
    let keys = active.query_map([&scope], |row| row.get::<_, [u8; 32]>(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(Some(crate::devices::LeaseGroup { users: aliases, active: keys }))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceRead {
    proof: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    login: bool,
}

pub(crate) async fn device_view(
    State(app): State<Shared>,
    Json(input): Json<DeviceRead>,
) -> Result<impl axum::response::IntoResponse, Failure> {
    let denied = || Failure(StatusCode::UNAUTHORIZED, "invalid_device_proof".into());
    let (wire, label) = input.proof.split_once('~').unwrap_or((&input.proof, ""));
    let proof = if input.login {
        verify(wire, "garlic:device-login:v1:", b"Garlic device login v1\0")
    } else {
        verify(wire, "garlic:view:v1:", b"Garlic subscription view v1\0")
    }.ok_or_else(denied)?;
    if let Some(remote) = &app.authority {
        let view = remote.request("v1/subscription/device/view", "", Some(json!(input))).await?;
        if let Some(token) = view["device_session"].as_str() {
            crate::http::await_portable_session(&app, token).await?;
        }
        return Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], Json(view)));
    }
    let login = input.login;
    let confirmed = proof.confirmed_name(label).map(str::to_owned);
    let view = blocking(move || -> Result<Option<Value>, SessionError> {
        let Some(path) = std::env::var_os("GARLIC_SUBSCRIPTION_DB") else { return Ok(None); };
        let path = std::path::Path::new(&path);
        let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
        if proof.expires <= now || proof.expires > now + LIFETIME_SECS { return Ok(None); }
        let binding: Option<(String, Option<i64>)> = tx.query_row(
            "SELECT subscription_id,revoked_at FROM devices WHERE installation_key=?1",
            [proof.key], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        let Some((owner, revoked)) = binding else { return Ok(None); };
        if revoked.is_some() {
            return if login { Err(crate::devices::DeviceError::Revoked.into()) } else { Ok(None) };
        }
        tx.execute("DELETE FROM pairing_requests WHERE expires_at<=?1", [now])?;
        if tx.execute("INSERT INTO pairing_requests(challenge_hash,installation_key,expires_at,consumed_at) VALUES(?1,?2,?3,?4) ON CONFLICT(challenge_hash) DO NOTHING",
            params![proof.nonce_hash, proof.key, proof.expires, now])? == 0 { return Ok(None); }
        if let Some(name) = confirmed.as_deref().or(proof.platform_name) {
            tx.execute("UPDATE devices SET display_name=?1 WHERE installation_key=?2 AND display_name<>?1 AND (?3 OR display_name IN ('Garlic Legacy','Garlic для Android','Garlic для Windows'))", params![name, proof.key, confirmed.is_some()])?;
        }
        let mut view = crate::subscriptions::summary(&tx, path, &owner)?;
        if let Some(view) = view.as_mut().filter(|_| login) {
            let scope = Uuid::parse_str(&owner)?;
            crate::subscriptions::eligible_share_scope(&app, &tx, scope)?;
            let (alias, token) = app.accounts.paired_device_session(scope, proof.key)?;
            tx.execute("INSERT INTO account_aliases VALUES (?1,?2,'Ключ подписки') ON CONFLICT(legacy_user_id) DO NOTHING",
                params![alias.to_string(), owner])?;
            if crate::subscriptions::subscription_id(&tx, alias)? != scope {
                return Err(crate::accounts::denied());
            }
            view["device_session"] = json!(token);
        }
        tx.commit()?;
        Ok(view)
    }).await?;
    view.map(|view| ([(axum::http::header::CACHE_CONTROL, "no-store")], Json(view))).ok_or_else(denied)
}
