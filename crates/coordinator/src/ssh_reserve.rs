//! Local authority TLS enrollment for already-approved, managed SSH exits.
use crate::http::{bearer, Failure, Shared};
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, HeaderValue, Response, StatusCode},
    response::IntoResponse,
    Json,
};
use base64::{engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD}, Engine};
use garlic_registry::managed_ssh as registry;
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{io::Read, path::PathBuf, time::Duration};
use tokio::sync::Semaphore;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExitProfile {
    exit: String,
    address: String,
    user: String,
    host_fingerprint: String,
}

impl ExitProfile {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let value: Self = serde_json::from_slice(bytes).ok()?;
        let host_pin = value.host_fingerprint.strip_prefix("SHA256:")?;
        let pin = STANDARD_NO_PAD.decode(host_pin).ok()?;
        let url = reqwest::Url::parse(&value.address).ok()?;
        let host = url.host_str()?.trim_matches(['[', ']']);
        let host_ok = host.parse::<std::net::IpAddr>().is_ok() || (host.len() <= 253
            && host.split('.').all(|label| (1..=63).contains(&label.len())
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len()-1].is_ascii_alphanumeric()
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')));
        if !host_ok || !registry::valid_exit(&value.exit) || !registry::managed_user(&value.user)
            || value.address.len() > 240 || url.scheme() != "ssh"
            || url.host_str().is_none() || !url.port().is_some_and(|p| p != 0)
            || !url.username().is_empty() || url.password().is_some()
            || !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some()
            || url.as_str() != value.address
            || pin.len() != 32 || STANDARD_NO_PAD.encode(pin) != host_pin
        {
            return None;
        }
        Some(value)
    }

    fn load(path: PathBuf) -> Result<Self, Failure> {
        if !path.is_absolute() { return Err(unavailable()); }
        let mut bytes = Vec::new();
        std::fs::File::open(path).and_then(|file| file.take(4097).read_to_end(&mut bytes))
            .map_err(|_| unavailable())?;
        if bytes.len() > 4096 { return Err(unavailable()); }
        Self::parse(&bytes).ok_or_else(unavailable)
    }
}

fn unavailable() -> Failure {
    Failure(StatusCode::SERVICE_UNAVAILABLE, "ssh_reserve_unavailable".into())
}

fn denied() -> Failure {
    Failure(StatusCode::UNAUTHORIZED, "invalid_ssh_enrollment".into())
}

fn fixed<const N: usize>(value: &str) -> Result<[u8; N], Failure> {
    if value.len() != (N * 4).div_ceil(3) { return Err(denied()); }
    URL_SAFE_NO_PAD.decode(value).ok().and_then(|raw| raw.try_into().ok()).ok_or_else(denied)
}

fn ssh_fingerprint(key: &[u8; 32]) -> String {
    let wire = [b"\0\0\0\x0bssh-ed25519\0\0\0\x20".as_slice(), key].concat();
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(wire)))
}

async fn work(
    app: Shared,
    headers: HeaderMap,
    f: impl FnOnce(&mut Connection, &str, ExitProfile) -> Result<Value, Failure> + Send + 'static,
) -> Result<Response<Body>, Failure> {
    let path: PathBuf = std::env::var_os("GARLIC_SSH_RESERVE_PROFILE").ok_or_else(|| {
        Failure(StatusCode::NOT_FOUND, "ssh_reserve_unavailable".into())
    })?.into();
    if app.authority.is_some() {
        // Never use the forwarding node's potentially stale account/registry copy.
        return Err(unavailable());
    }
    let token = bearer(&headers)?.to_owned();
    let database: PathBuf = std::env::var_os("GARLIC_SUBSCRIPTION_DB").ok_or_else(unavailable)?.into();
    static WORK: Semaphore = Semaphore::const_new(24);
    let permit = WORK.try_acquire().map_err(|_| unavailable())?;
    let payload = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (user, _) = app.accounts.user(&token)?;
        let profile = ExitProfile::load(path)?;
        let mut db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|_| unavailable())?;
        db.busy_timeout(Duration::from_millis(500)).map_err(|_| unavailable())?;
        f(&mut db, &user.id.to_string(), profile)
    }).await.map_err(|_| unavailable())??;
    let mut response = Json(payload).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Issue {
    installation_key: String,
}

pub(crate) async fn issue(
    State(app): State<Shared>, headers: HeaderMap, Json(input): Json<Issue>,
) -> Result<Response<Body>, Failure> {
    let id = fixed(&input.installation_key)?;
    work(app, headers, move |db, owner, profile| {
        let nonce = registry::issue_for_owner(db, owner, &id, &profile.exit).map_err(|_| denied())?;
        Ok(json!({
            "exit": profile.exit, "nonce": URL_SAFE_NO_PAD.encode(nonce), "expires_in": 120,
        }))
    }).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Redeem {
    installation_key: String,
    ssh_public_key: String,
    nonce: String,
    installation_signature: String,
    ssh_signature: String,
}

pub(crate) async fn redeem(
    State(app): State<Shared>, headers: HeaderMap, Json(input): Json<Redeem>,
) -> Result<Response<Body>, Failure> {
    let id = fixed(&input.installation_key)?;
    let ssh = fixed(&input.ssh_public_key)?;
    let nonce = fixed(&input.nonce)?;
    let installation_signature = fixed(&input.installation_signature)?;
    let ssh_signature = fixed(&input.ssh_signature)?;
    work(app, headers, move |db, owner, profile| {
        registry::redeem_for_owner(db, owner, &id, &ssh, &nonce, &profile.exit, &installation_signature, &ssh_signature)
            .map_err(|_| denied())?;
        Ok(json!({
            "exit": profile.exit, "address": profile.address, "user": profile.user,
            "host_fingerprint": profile.host_fingerprint,
            "identity_fingerprint": ssh_fingerprint(&ssh),
        }))
    }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_strict_public_metadata_is_accepted() {
        let mut good = json!({
            "exit":"fixture-exit","address":"ssh://fixture.invalid:2222",
            "user":"garlic-ssh-managed-fixture","host_fingerprint":format!("SHA256:{}", STANDARD_NO_PAD.encode([1;32]))
        });
        let parse = |v| ExitProfile::parse(&serde_json::to_vec(&v).unwrap());
        assert!(parse(good.clone()).is_some());
        good["password"] = "fixture - unacceptable".into();
        assert!(parse(good.clone()).is_none());
        good.as_object_mut().unwrap().remove("password");
        good["address"] = "ssh://fixture.invalid".into();
        assert!(parse(good.clone()).is_none());
        good["address"] = "ssh://manual@fixture.invalid:2222".into();
        assert!(parse(good.clone()).is_none());
        good["address"] = "ssh://*:2222".into();
        assert!(parse(good.clone()).is_none());
        good["address"] = "ssh://fixture.invalid:2222".into();
        good["user"] = "manual".into();
        assert!(parse(good).is_none());
    }
}
