use crate::http::{bearer, blocking, Failure, Shared};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use garlic_relay_session::SessionError;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};
use uuid::Uuid;

const PREMIUM_SQL: &str = "CREATE TABLE IF NOT EXISTS subscription_premium (
    subscription_id TEXT PRIMARY KEY NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    quota_gb INTEGER NOT NULL CHECK (quota_gb > 0)
) STRICT";

fn premium_quota(db: &Connection, scope: &str) -> rusqlite::Result<Option<i64>> {
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='subscription_premium' AND type='table')", [], |row| row.get::<_, bool>(0))? {
        return Ok(None);
    }
    db.query_row("SELECT quota_gb FROM subscription_premium WHERE subscription_id=?1", [scope], |row| row.get(0)).optional()
}

pub(crate) fn set_premium(path: &Path, scope: &str, quota: Option<i64>) -> Result<(), SessionError> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid premium assignment");
    let scope = Uuid::parse_str(scope).map_err(|_| invalid())?.to_string();
    let quota = quota.ok_or_else(invalid)?;
    if !(0..=1_000_000).contains(&quota) {
        return Err(invalid().into());
    }
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !tx.query_row("SELECT EXISTS(SELECT 1 FROM subscriptions WHERE id=?1)", [&scope], |row| row.get::<_, bool>(0))? {
        return Err(invalid().into());
    }
    tx.execute_batch(PREMIUM_SQL)?;
    if quota == 0 {
        tx.execute("DELETE FROM subscription_premium WHERE subscription_id=?1", [&scope])?;
    } else {
        tx.execute("INSERT INTO subscription_premium VALUES (?1,?2) ON CONFLICT(subscription_id) DO UPDATE SET quota_gb=excluded.quota_gb",
                   rusqlite::params![scope, quota])?;
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn admin_provision(path: &Path, id: &str, name: &str) -> Result<(), SessionError> {
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let exists = tx.query_row("SELECT 1 FROM account_aliases WHERE legacy_user_id=?1", [id], |_| Ok(()))
        .optional()?.is_some();
    if !exists {
        tx.execute("INSERT INTO subscriptions (id,display_name,device_limit) VALUES (?1,?2,5)",
                   rusqlite::params![id, name])?;
        tx.execute("INSERT INTO account_aliases (legacy_user_id,subscription_id,display_name) VALUES (?1,?1,?2)",
                   rusqlite::params![id, name])?;
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn admin_summaries(
    path: &Path, users: &mut [Value], devices: &crate::devices::DeviceStore,
) -> Result<(), SessionError> {
    let active_legacy = devices.active_legacy_devices()?;
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    let tx = db.transaction()?;
    let mut query = tx.prepare(
        "SELECT a.legacy_user_id, s.id, s.display_name, s.device_limit, a.display_name
         FROM account_aliases a JOIN subscriptions s ON s.id=a.subscription_id",
    )?;
    let summaries = query.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, (
            row.get::<_, String>(1)?, row.get::<_, String>(2)?,
            row.get::<_, Option<i64>>(3)?, row.get::<_, String>(4)?,
        )))
    })?.collect::<Result<BTreeMap<_, _>, _>>()?;
    let mut online: BTreeMap<&str, BTreeMap<&str, &str>> = BTreeMap::new();
    for (user, (group, _, _, alias)) in &summaries {
        if let Some(ids) = Uuid::parse_str(user).ok().and_then(|id| active_legacy.get(&id)) {
            let group_devices = online.entry(group).or_default();
            for id in ids {
                group_devices.entry(id).or_insert(alias);
            }
        }
    }
    let mut by_group: BTreeMap<&str, (Vec<Value>, Option<i64>)> = BTreeMap::new();
    for user in users {
        if let Some((id, name, limit, _)) = user["user_id"].as_str().and_then(|id| summaries.get(id)) {
            let (registered, premium) = match by_group.entry(id.as_str()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert((registered_devices(&tx, id)?, premium_quota(&tx, id)?))
                }
            };
            user["subscription_id"] = json!(id);
            user["subscription_name"] = json!(name);
            user["device_limit"] = json!(limit);
            user["active_devices"] = json!(registered.len());
            user["devices"] = json!(registered);
            user["legacy_online"] = json!(online.get(id.as_str()).into_iter().flat_map(|group| {
                group.iter().map(|(id, alias)| json!({"id": id, "alias": alias}))
            }).collect::<Vec<_>>());
            user["premium_gb"] = json!(premium);
        } else if user["username"].as_str().is_some_and(|name| name.starts_with("svc-") || name == "sni_gateway") {
            user["account_kind"] = json!("service");
        }
    }
    Ok(())
}

fn registered_devices(db: &Connection, id: &str) -> rusqlite::Result<Vec<Value>> {
    let mut query = db.prepare_cached(
        "SELECT lower(hex(installation_key)),display_name,enrolled_at,last_seen_at
         FROM devices WHERE subscription_id=?1 AND revoked_at IS NULL
         ORDER BY enrolled_at,installation_key",
    )?;
    let rows = query.query_map([id], |row| {
        Ok(json!({
            "id": row.get::<_, String>(0)?,
            "name": row.get::<_, String>(1)?,
            "enrolled_at": row.get::<_, i64>(2)?,
            "last_seen_at": row.get::<_, Option<i64>>(3)?,
        }))
    })?;
    rows.collect()
}

const SHARE_KEYS_SQL: &str = "CREATE TABLE IF NOT EXISTS subscription_keys (
    subscription_id TEXT PRIMARY KEY NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    user_id TEXT UNIQUE NOT NULL,
    token TEXT NOT NULL
) STRICT";

pub(crate) fn eligible_share_scope(app: &Shared, db: &Connection, scope: Uuid) -> Result<(), SessionError> {
    let aliases = group_aliases(db, scope)?;
    if app.accounts.subscription_has_active_member(&aliases)? { Ok(()) }
    else { Err(crate::accounts::SubscriptionExpired.into()) }
}

pub(crate) fn group_aliases(db: &Connection, scope: Uuid) -> Result<Vec<Uuid>, SessionError> {
    let mut statement = db.prepare("SELECT legacy_user_id FROM account_aliases WHERE subscription_id=?1")?;
    let ids = statement.query_map([scope.to_string()], |row| row.get::<_, String>(0))?;
    let mut aliases = Vec::new();
    for id in ids { aliases.push(Uuid::parse_str(&id?)?); }
    Ok(aliases)
}

pub(crate) fn subscription_id(db: &Connection, user: Uuid) -> Result<Uuid, SessionError> {
    let id: String = db.query_row("SELECT subscription_id FROM account_aliases WHERE legacy_user_id=?1",
                                  [user.to_string()], |row| row.get(0))?;
    Ok(Uuid::parse_str(&id)?)
}

pub(crate) fn require_share_subscription(app: &Shared, user: &garlic_relay_data::control::User) -> Result<(), SessionError> {
    if !user.username.starts_with(crate::accounts::admin::SUBSCRIPTION_ACCOUNT_PREFIX) {
        return Ok(());
    }
    let path = std::env::var_os("GARLIC_SUBSCRIPTION_DB").ok_or("subscription registry unavailable")?;
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    eligible_share_scope(app, &db, subscription_id(&db, user.id)?)
}

pub(crate) async fn copy_key(
    State(app): State<Shared>,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse, Failure> {
    let token = bearer(&headers)?.to_owned();
    if token.starts_with("gp_") {
        return Err(Failure(StatusCode::FORBIDDEN, "subscription_key_required".into()));
    }
    let value = if let Some(remote) = &app.authority {
        remote.request("v1/subscription/key", &token, Some(json!({}))).await?
    } else {
        blocking(move || {
            let (user, _) = app.accounts.user(&token)?;
            let path = std::env::var_os("GARLIC_SUBSCRIPTION_DB").ok_or("subscription registry unavailable")?;
            let path = Path::new(&path);
            let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let scope = subscription_id(&db, user.id)?;
            Ok(json!({"id":scope,"key":shared_key(&app, path, scope)?}))
        }).await?
    };
    Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], Json(value)))
}

pub(crate) fn shared_key(app: &Shared, path: &Path, scope: Uuid) -> Result<String, SessionError> {
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    eligible_share_scope(app, &tx, scope)?;
    tx.execute_batch(SHARE_KEYS_SQL)?;
    let id = scope.to_string();
    let previous: Option<String> = tx.query_row("SELECT token FROM subscription_keys WHERE subscription_id=?1",
                                               [&id], |row| row.get(0)).optional()?;
    let (alias, key) = app.accounts.subscription_key(scope, previous.as_deref())?;
    tx.execute("INSERT INTO account_aliases VALUES (?1,?2,'Ключ подписки') ON CONFLICT(legacy_user_id) DO NOTHING",
               rusqlite::params![alias.to_string(), id])?;
    if subscription_id(&tx, alias)? != scope { return Err(crate::accounts::denied()); }
    tx.execute("INSERT INTO subscription_keys VALUES (?1,?2,?3) ON CONFLICT(subscription_id) DO UPDATE
                SET user_id=excluded.user_id,token=excluded.token",
               rusqlite::params![id, alias.to_string(), key])?;
    tx.commit()?;
    Ok(key)
}

#[derive(serde::Deserialize, serde::Serialize)]
struct DownloadGrant {
    scope: String,
    publisher: String,
    url: String,
    expires_at: u64,
    #[serde(default, skip_serializing_if="Option::is_none")]
    node_status: Option<StatusGrant>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct StatusGrant {
    scope: String,
    publisher: String,
    url: String,
    expires_at: u64,
}

fn download_grant(path: &Path, subscription: &str) -> Option<DownloadGrant> {
    use std::{
        collections::BTreeMap,
        io::Read,
        time::{SystemTime, UNIX_EPOCH},
    };
    let scope = Uuid::parse_str(subscription).ok()?.simple().to_string();
    let file = std::fs::File::open(path.with_file_name("snapshot-downloads.json")).ok()?;
    if file.metadata().ok()?.len() > 8 * 1024 * 1024 {
        return None;
    }
    let mut grants: BTreeMap<String, DownloadGrant> =
        serde_json::from_reader(file.take(8 * 1024 * 1024 + 1)).ok()?;
    let grant = grants.remove(&scope)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    (grant.scope == scope
        && grant.expires_at > now
        && grant.url.starts_with("https://")
        && grant.publisher.len() == 64
        && grant.publisher.bytes().all(|b| b.is_ascii_hexdigit()))
    .then_some(grant)
}

fn lookup(path: &Path, user_id: Uuid) -> Result<Option<Value>, SessionError> {
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    let id: Option<String> = tx.query_row(
        "SELECT subscription_id FROM account_aliases WHERE legacy_user_id=?1",
        [user_id.to_string()], |r| r.get(0),
    ).optional()?;
    let Some(id) = id else { return Ok(None); };
    summary(&tx, path, &id)
}

pub(crate) fn summary(tx: &rusqlite::Transaction<'_>, path: &Path, id: &str) -> Result<Option<Value>, SessionError> {
    let Some(mut summary) = tx.query_row(
        "SELECT id,display_name,device_limit FROM subscriptions WHERE id=?1", [id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "display_name": r.get::<_, String>(1)?,
                "device_limit": r.get::<_, Option<i64>>(2)?,
                "manage_servers": false,
            }))
        }
    ).optional()? else { return Ok(None); };
    let devices = registered_devices(tx, id)?;
    summary["active_devices"] = json!(devices.len());
    summary["devices"] = json!(devices);
    summary["maintenance_nodes"] = json!(garlic_registry::maintenance::nodes(tx)?);
    if let Some(quota) = premium_quota(tx, id)? {
        summary["premium_gb"] = json!(quota);
    }
    if let Some(grant) = summary["id"]
        .as_str()
        .and_then(|id| download_grant(path, id))
    {
        summary["snapshot_download"] = json!(grant);
    }
    Ok(Some(summary))
}

pub(crate) async fn me(
    State(app): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Value>, Failure> {
    let token = bearer(&headers)?.to_owned();
    if let Some(remote) = &app.authority {
        return Ok(Json(
            remote.request("v1/subscription/me", &token, None).await?,
        ));
    }
    let result = blocking(move || {
        let (user, _) = app.accounts.user(&token)?;
        match std::env::var_os("GARLIC_SUBSCRIPTION_DB") {
            Some(path) => Ok(lookup(Path::new(&path), user.id)?.map(|mut view| {
                view["manage_servers"] = json!(user.role == garlic_relay_data::control::Role::Admin);
                view
            })),
            None => Ok(None),
        }
    })
    .await?;
    result
        .map(Json)
        .ok_or_else(|| Failure(StatusCode::NOT_FOUND, "subscription_unavailable".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn premium_quota_is_scoped_and_removed_cleanly() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("registry.db");
        let mut db = Connection::open(&path).unwrap();
        let first = Uuid::new_v4().to_string();
        let second = Uuid::new_v4().to_string();
        db.execute_batch(garlic_registry::SCHEMA).unwrap();
        for id in [&first, &second] {
            db.execute("INSERT INTO subscriptions VALUES(?,'Test',5)", [id]).unwrap();
        }
        assert!(set_premium(&path, &first, Some(-1)).is_err());
        assert!(set_premium(&path, &Uuid::new_v4().to_string(), Some(5)).is_err());
        set_premium(&path, &first, Some(20)).unwrap();
        let tx = db.transaction().unwrap();
        assert_eq!(summary(&tx, &path, &first).unwrap().unwrap()["premium_gb"], 20);
        assert!(summary(&tx, &path, &second).unwrap().unwrap().get("premium_gb").is_none());
        tx.commit().unwrap();
        set_premium(&path, &first, Some(0)).unwrap();
        let tx = db.transaction().unwrap();
        assert!(summary(&tx, &path, &first).unwrap().unwrap().get("premium_gb").is_none());
    }

    #[test]
    fn alias_subscription_lookup_reports_maintenance() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("registry.db");
        let mut db = Connection::open(&path).unwrap();
        let user = Uuid::new_v4();
        db.execute_batch(garlic_registry::SCHEMA).unwrap();
        db.execute("INSERT INTO subscriptions VALUES('group','Test',5)", []).unwrap();
        db.execute("INSERT INTO account_aliases VALUES(?,'group','Alias')", [user.to_string()]).unwrap();
        assert_eq!(lookup(&path, user).unwrap().unwrap()["maintenance_nodes"], json!([]));
        garlic_registry::maintenance::set(&mut db, "w3.cs2u.ru", true).unwrap();
        assert_eq!(lookup(&path, user).unwrap().unwrap()["maintenance_nodes"], json!(["t2"]));
        assert!(lookup(&path, Uuid::new_v4()).unwrap().is_none());
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct RevokeDevice {
    device_id: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct MaintenanceChange {
    node: String,
    enabled: bool,
}

pub(crate) async fn set_maintenance(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(change): Json<MaintenanceChange>,
) -> Result<Json<Value>, Failure> {
    let token = bearer(&headers)?.to_owned();
    if let Some(remote) = &app.authority {
        return Ok(Json(remote.request("v1/infra/maintenance", &token, Some(json!(change))).await?));
    }
    let nodes = blocking(move || {
        app.accounts.require_admin(&token)?;
        let path = std::env::var_os("GARLIC_SUBSCRIPTION_DB").ok_or("subscription registry unavailable")?;
        let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        garlic_registry::maintenance::set(&mut db, &change.node, change.enabled)?;
        garlic_registry::maintenance::nodes(&db)
    }).await?;
    Ok(Json(json!({"maintenance_nodes": nodes})))
}

pub(crate) async fn revoke_device(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<RevokeDevice>,
) -> Result<Json<Value>, Failure> {
    let token = bearer(&headers)?.to_owned();
    if token.starts_with("gp_") {
        return Err(Failure(StatusCode::FORBIDDEN, "subscription_key_required".into()));
    }
    if input.device_id.len() != 64 || !input.device_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Failure(StatusCode::BAD_REQUEST, "invalid_device_id".into()));
    }
    let id = input.device_id.to_ascii_uppercase();
    if let Some(remote) = &app.authority {
        return Ok(Json(
            remote
                .request(
                    "v1/subscription/device/revoke",
                    &token,
                    Some(json!({"device_id": id})),
                )
                .await?,
        ));
    }
    let found = blocking(move || {
        let (user, _) = app.accounts.user(&token)?;
        let Some(path) = std::env::var_os("GARLIC_SUBSCRIPTION_DB") else {
            return Ok(false);
        };
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.pragma_update(None, "foreign_keys", true)?;
        // A retry preserves the original timestamp. Unknown and foreign devices
        // produce the same result, even if the caller knows their public IDs.
        let changed = db.execute(
            "UPDATE devices SET revoked_at=coalesce(revoked_at, unixepoch())
             WHERE hex(installation_key)=?1 AND subscription_id=(
                 SELECT subscription_id FROM account_aliases WHERE legacy_user_id=?2
             )",
            rusqlite::params![id, user.id.to_string()],
        )?;
        Ok(changed == 1)
    })
    .await?;
    if !found {
        return Err(Failure(StatusCode::NOT_FOUND, "device_unavailable".into()));
    }
    Ok(Json(json!({"revoked":true})))
}
