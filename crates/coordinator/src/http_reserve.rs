//! Opt-in personal HTTPS CONNECT on the authoritative daemon's native TLS listener.
use crate::http::{bearer, blocking, Failure, Shared};
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version},
    response::IntoResponse,
    Json,
};
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
use garlic_registry::http_reserve as registry;
use garlic_relay_session::destination;
use hyper_util::rt::TokioIo;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde::Deserialize;
use serde_json::json;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};

#[derive(Clone)]
struct Config {
    registry: PathBuf,
    audience: String,
}

fn enabled() -> bool {
    std::env::var_os("GARLIC_HTTP_RESERVE_AUDIENCE").is_some()
}

fn config(app: &Shared) -> Result<Config, Failure> {
    if !enabled() {
        return Err(Failure(StatusCode::NOT_FOUND, "http_reserve_unavailable".into()));
    }
    // A forwarding node never issues or verifies credentials against its own
    // copies of live account/registry data.
    if app.authority.is_some() {
        return Err(unavailable());
    }
    Ok(Config {
        registry: std::env::var_os("GARLIC_SUBSCRIPTION_DB").ok_or_else(unavailable)?.into(),
        audience: std::env::var("GARLIC_HTTP_RESERVE_AUDIENCE").map_err(|_| unavailable())?,
    })
}

fn unavailable() -> Failure {
    Failure(StatusCode::SERVICE_UNAVAILABLE, "http_reserve_unavailable".into())
}

fn denied() -> Failure {
    Failure(StatusCode::UNAUTHORIZED, "invalid_http_reserve_proof".into())
}

fn db(cfg: &Config, flags: OpenFlags) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(&cfg.registry, flags)?;
    db.busy_timeout(Duration::from_millis(500))?;
    Ok(db)
}

fn b64<const SIZE: usize>(input: &str) -> Option<[u8; SIZE]> {
    if input.len() != (SIZE * 4).div_ceil(3) {
        return None;
    }
    URL_SAFE_NO_PAD.decode(input).ok()?.try_into().ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Issue {
    installation_key: String,
    nonce: String,
    expires_at: i64,
    signature: String,
}

pub(crate) async fn issue(
    State(app): State<Shared>,
    Json(input): Json<Issue>,
) -> Result<Response<Body>, Failure> {
    let cfg = config(&app)?;
    let proof = registry::Proof {
        installation_key: b64(&input.installation_key).ok_or_else(denied)?,
        nonce: b64(&input.nonce).ok_or_else(denied)?,
        expires_at: input.expires_at,
        signature: b64(&input.signature).ok_or_else(denied)?,
    };
    let audience = cfg.audience.clone();
    static ISSUE_WORK: Semaphore = Semaphore::const_new(32);
    let permit = ISSUE_WORK.try_acquire().map_err(|_| unavailable())?;
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut db = db(&cfg, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        registry::issue(&mut db, &cfg.audience, &proof)
    }).await.map_err(|_| unavailable())?;
    let grant = match result {
        Ok(value) => value,
        Err(registry::Error::Denied) => return Err(denied()),
        Err(_) => return Err(unavailable()),
    };
    let mut response = Json(json!({
        "audience": audience,
        "username": registry::BASIC_USERNAME,
        "password": grant.password_for_tls_response(),
        "expires_at": grant.expires_at,
    })).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Revoke {
    device_id: String,
}

pub(crate) async fn revoke(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<Revoke>,
) -> Result<Response<Body>, Failure> {
    let cfg = config(&app)?;
    let token = bearer(&headers)?.to_owned();
    let installation_key = garlic_registry::export::decode_hex::<32>(&input.device_id)
        .map_err(|_| Failure(StatusCode::BAD_REQUEST, "invalid_device_id".into()))?;
    let result = blocking(move || {
        let (user, _) = app.accounts.user(&token)?;
        let removed = (|| -> Result<bool, registry::Error> {
            let mut db = db(&cfg, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.pragma_update(None, "foreign_keys", true)?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let owned: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM devices d JOIN account_aliases a USING(subscription_id)
                   WHERE a.legacy_user_id=?1 AND d.installation_key=?2)",
                params![user.id.to_string(), installation_key], |row| row.get(0),
            )?;
            if !owned {
                return Ok(false);
            }
            registry::revoke_access(&tx, &installation_key, &cfg.audience)?;
            tx.commit()?;
            Ok(true)
        })();
        Ok(removed)
    }).await?.map_err(|_| unavailable())?;
    if !result {
        return Err(Failure(StatusCode::NOT_FOUND, "device_unavailable".into()));
    }
    Ok(Json(json!({"revoked":true})).into_response())
}

/// Native TLS only. Do not intercept stock TrustTunnel (HTTP/2).
pub(crate) fn matches(request: &Request<hyper::body::Incoming>) -> bool {
    enabled() && request.method() == Method::CONNECT && request.version() == Version::HTTP_11
}

fn reply(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"garlic-reserve\""),
        );
    }
    response
}

struct Credentials(String, String);

fn credentials(headers: &HeaderMap) -> Option<Credentials> {
    let mut values = headers.get_all(header::PROXY_AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") || encoded.len() > 128 {
        return None;
    }
    let bytes = STANDARD.decode(encoded).ok()?;
    let raw = std::str::from_utf8(&bytes).ok()?;
    let (user, password) = raw.split_once(':')?;
    Some(Credentials(user.to_owned(), password.to_owned()))
}

async fn authorized(cfg: Arc<Config>, creds: Arc<Credentials>) -> Option<bool> {
    static VERIFY_WORK: Semaphore = Semaphore::const_new(48);
    let permit = VERIFY_WORK.try_acquire().ok()?;
    timeout(Duration::from_secs(1), tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let db = db(&cfg, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        registry::verify_basic(&db, &cfg.audience, &creds.0, &creds.1).ok()
    }))
    .await.ok()?.ok()?
}

pub(crate) async fn connect(
    mut request: Request<hyper::body::Incoming>,
    app: Shared,
    loopback_fixture: bool,
) -> Response<Body> {
    let Ok(cfg) = config(&app) else {
        return reply(StatusCode::SERVICE_UNAVAILABLE);
    };
    let cfg = Arc::new(cfg);
    let Some(credentials) = credentials(request.headers()).map(Arc::new) else {
        return reply(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    };
    static OPEN_TUNNELS: Semaphore = Semaphore::const_new(128);
    let Ok(permit) = OPEN_TUNNELS.try_acquire() else {
        return reply(StatusCode::SERVICE_UNAVAILABLE);
    };
    match authorized(cfg.clone(), credentials.clone()).await {
        Some(true) => {},
        Some(false) => return reply(StatusCode::PROXY_AUTHENTICATION_REQUIRED),
        None => return reply(StatusCode::SERVICE_UNAVAILABLE),
    }
    let Some(target) = request.uri().authority().map(|authority| authority.as_str().to_owned()) else {
        return reply(StatusCode::BAD_REQUEST);
    };
    // Authority-form CONNECT only; do not accept HTTP origin/absolute form.
    if request.uri().scheme().is_some() || request.uri().path_and_query().is_some() {
        return reply(StatusCode::BAD_REQUEST);
    }
    let Ok(Ok(Some(address))) = timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || destination::select(&target, loopback_fixture)),
    ).await else {
        return reply(StatusCode::FORBIDDEN);
    };
    let Ok(Ok(mut socket)) = timeout(Duration::from_secs(5), TcpStream::connect(address)).await else {
        return reply(StatusCode::BAD_GATEWAY);
    };
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _permit = permit;
        let Ok(Ok(tunnel)) = timeout(Duration::from_secs(5), upgrade).await else { return; };
        if authorized(cfg.clone(), credentials.clone()).await != Some(true) {
            return;
        }
        let mut tunnel = TokioIo::new(tunnel);
        let revalidate = async {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if authorized(cfg.clone(), credentials.clone()).await != Some(true) {
                    break;
                }
            }
        };
        tokio::select! {
            biased;
            _ = revalidate => {},
            _ = tokio::io::copy_bidirectional(&mut tunnel, &mut socket) => {},
        }
    });
    reply(StatusCode::OK)
}
