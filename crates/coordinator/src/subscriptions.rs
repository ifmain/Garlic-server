use crate::http::{bearer, blocking, Failure, Shared};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use garlic_relay_session::SessionError;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;
use uuid::Uuid;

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
    let devices = {
        let mut query = tx.prepare(
            "SELECT lower(hex(installation_key)),display_name,enrolled_at,last_seen_at
             FROM devices WHERE subscription_id=?1 AND revoked_at IS NULL
             ORDER BY enrolled_at,installation_key",
        )?;
        let rows = query.query_map([summary["id"].as_str().expect("string column")], |row| {
            Ok(json!({
                "id": row.get::<_, String>(0)?,
                "name": row.get::<_, String>(1)?,
                "enrolled_at": row.get::<_, i64>(2)?,
                "last_seen_at": row.get::<_, Option<i64>>(3)?,
            }))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    summary["active_devices"] = json!(devices.len());
    summary["devices"] = json!(devices);
    summary["maintenance_nodes"] = json!(garlic_registry::maintenance::nodes(tx)?);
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
