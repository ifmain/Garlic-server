use crate::http::{bearer, blocking, Failure, Shared};
use axum::{extract::State, http::{HeaderMap, StatusCode}, Json};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const STAGES: [&str; 12] = [
    "discovery", "login", "profile", "directory", "device_claim", "device_check",
    "device_renew", "subscription", "account_admin", "fleet_admin", "stream_open", "exchange_open",
];

#[derive(Default)]
struct Requests {
    requests: AtomicU64,
    client_errors: AtomicU64,
    server_errors: AtomicU64,
    slow: AtomicU64,
    max_ms: AtomicU64,
}

static REQUESTS: [Requests; STAGES.len()] = [const {
    Requests {
        requests: AtomicU64::new(0), client_errors: AtomicU64::new(0),
        server_errors: AtomicU64::new(0), slow: AtomicU64::new(0), max_ms: AtomicU64::new(0),
    }
}; STAGES.len()];

pub(crate) fn record(stage: &str, status: StatusCode, elapsed_ms: u64) -> bool {
    let Some(index) = STAGES.iter().position(|name| *name == stage) else { return false; };
    let stats = &REQUESTS[index];
    stats.requests.fetch_add(1, Relaxed);
    stats.max_ms.fetch_max(elapsed_ms, Relaxed);
    let slow = (elapsed_ms >= 1_000).then(|| stats.slow.fetch_add(1, Relaxed) + 1);
    let sample = if status.is_server_error() {
        Some(stats.server_errors.fetch_add(1, Relaxed) + 1)
    } else if status.is_client_error() {
        Some(stats.client_errors.fetch_add(1, Relaxed) + 1)
    } else {
        slow
    };
    sample.is_some_and(|count| count <= 3 || count.is_power_of_two())
}

fn diagnostics() -> Value {
    #[cfg(target_os = "linux")]
    let (rss_kib, load_1m) = (
        std::fs::read_to_string("/proc/self/status").ok().and_then(|status| {
            status.lines().find_map(|line| line.strip_prefix("VmRSS:")
                .and_then(|entry| entry.split_whitespace().next())?.parse::<u64>().ok())
        }),
        std::fs::read_to_string("/proc/loadavg").ok().and_then(|load| {
            load.split_whitespace().next()?.parse::<f64>().ok()
        }),
    );
    #[cfg(not(target_os = "linux"))]
    let (rss_kib, load_1m) = (None::<u64>, None::<f64>);
    let stages = STAGES.into_iter().zip(&REQUESTS).map(|(stage, counts)| json!({
        "stage": stage, "requests": counts.requests.load(Relaxed),
        "client_errors": counts.client_errors.load(Relaxed),
        "server_errors": counts.server_errors.load(Relaxed),
        "slow": counts.slow.load(Relaxed), "max_ms": counts.max_ms.load(Relaxed),
    })).collect::<Vec<_>>();
    json!({"rss_kib":rss_kib,"load_1m":load_1m,"stages":stages})
}

async fn check(app: &Shared, headers: &HeaderMap) -> Result<(), Failure> {
    let token = bearer(headers)?.to_owned();
    if let Some(authority) = &app.authority {
        let reply = authority.request("v1/infra/access", &token, None).await?;
        if reply["manage_servers"] != true {
            return Err(Failure(StatusCode::FORBIDDEN, "admin_required".into()));
        }
    } else {
        let local = app.clone();
        blocking(move || local.accounts.require_admin(&token)).await?;
    }
    Ok(())
}

pub(crate) async fn access(State(app): State<Shared>, headers: HeaderMap) -> Result<Json<Value>, Failure> {
    check(&app, &headers).await?;
    Ok(Json(json!({"manage_servers":true})))
}

pub(crate) async fn list(State(app): State<Shared>, headers: HeaderMap) -> Result<Json<Value>, Failure> {
    check(&app, &headers).await?;
    let coordinator = json!({"name":"coordinator","state":"active","source":"process"});
    #[cfg(target_os = "linux")]
    let services = {
        let (system, user) = tokio::join!(units(false), units(true));
        std::iter::once(coordinator).chain(system).chain(user).collect::<Vec<_>>()
    };
    #[cfg(not(target_os = "linux"))]
    let services = vec![coordinator];
    let profile = configured_stunnel();
    let active = profile.is_some_and(|profile| services.iter().any(|row| {
        row["name"] == format!("garlic-stunnel@{profile}.service") && row["state"] == "active"
    }));
    Ok(Json(json!({
        "name":app.service_name, "services":services, "device_leases":app.require_device,
        "stunnel":profile.map(|profile| json!({"profile":profile,"active":active})),
        "diagnostics":diagnostics(),
    })))
}

fn configured_stunnel() -> Option<&'static str> {
    match std::env::var("GARLIC_STUNNEL_PROFILE").as_deref() {
        Ok("t1-exit") => Some("t1-exit"),
        Ok("t2-exit") => Some("t2-exit"),
        _ => None,
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct StunnelChange {
    profile: String,
    enabled: bool,
}

pub(crate) async fn stunnel(
    State(app): State<Shared>, headers: HeaderMap, Json(change): Json<StunnelChange>,
) -> Result<Json<Value>, Failure> {
    check(&app, &headers).await?;
    let profile = configured_stunnel().filter(|profile| *profile == change.profile)
        .ok_or_else(|| Failure(StatusCode::NOT_FOUND, "stunnel_profile_unavailable".into()))?;
    change_stunnel(profile, change.enabled).await?;
    Ok(Json(json!({"profile":profile,"active":change.enabled})))
}

#[cfg(target_os = "linux")]
async fn change_stunnel(profile: &str, enabled: bool) -> Result<(), Failure> {
    use std::{process::Stdio, time::Duration};
    let unit = format!("garlic-stunnel@{profile}.service");
    let mut cmd = tokio::process::Command::new("/usr/bin/systemctl");
    cmd.args(["--user", "--no-ask-password", if enabled {"start"} else {"stop"}, &unit])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
    if tokio::time::timeout(Duration::from_secs(8), cmd.status()).await
        .is_ok_and(|result| result.is_ok_and(|status| status.success())) {
        return Ok(());
    }
    Err(Failure(StatusCode::SERVICE_UNAVAILABLE, "stunnel_change_failed".into()))
}

#[cfg(not(target_os = "linux"))]
async fn change_stunnel(_: &str, _: bool) -> Result<(), Failure> {
    Err(Failure(StatusCode::SERVICE_UNAVAILABLE, "stunnel_change_failed".into()))
}

#[cfg(target_os = "linux")]
async fn units(user: bool) -> Vec<Value> {
    use std::{process::Stdio, time::Duration};
    let manager = if user { "user" } else { "system" };
    let mut cmd = tokio::process::Command::new("systemctl");
    if user { cmd.arg("--user"); }
    cmd.args(["show", "--no-pager", "--property=Id,ActiveState,LoadState"])
        .args(["garlic*.service", "stunnel*.service", "ifcall-signaling*.service",
            "nginx.service", "coturn.service", "garlic.service", "garlic-ru.service",
            "garlic-trusttunnel.service", "garlic-socks.service", "garlic-registry-sync.service", "stunnel4.service"]).stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
    if let Ok(Ok(reply)) = tokio::time::timeout(Duration::from_secs(2),cmd.output()).await {
        if reply.status.success() || (reply.status.code() == Some(4) && !reply.stdout.is_empty()) {
            return inventory(&String::from_utf8_lossy(&reply.stdout), manager);
        }
    }
    vec![json!({"name":"systemd","state":"unknown","source":manager})]
}

#[cfg(any(test, target_os = "linux"))]
fn inventory(output: &str, manager: &str) -> Vec<Value> {
    let mut found = Vec::new();
    for unit in output.split("\n\n") {
        let properties: std::collections::BTreeMap<_,_> = unit.lines().filter_map(|line| line.split_once('=')).collect();
        if let (Some(name), Some(load), Some(state)) = (properties.get("Id"), properties.get("LoadState"), properties.get("ActiveState")) {
            let managed = name.starts_with("garlic") || name.starts_with("stunnel")
                || name.starts_with("ifcall-signaling") || matches!(*name, "nginx.service" | "coturn.service");
            if managed && name.ends_with(".service") && *load != "not-found" {
                found.push(json!({"name":name,"state":state,"load":load,"source":manager}));
            }
        }
    }
    found.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    found.dedup_by(|a, b| a["name"] == b["name"]);
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventory_reports_loaded_instances_and_their_actual_states() {
        let rows = inventory("Id=garlic-w3-entry@de.service\nActiveState=active\nLoadState=loaded\n\nId=stunnel4.service\nLoadState=loaded\nActiveState=failed\n\nId=garlic-old.service\nLoadState=not-found\nActiveState=inactive\n", "user");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["name"], "garlic-w3-entry@de.service");
        assert_eq!(rows[1]["state"], "failed");
        assert_eq!(rows[1]["source"], "user");
    }
}
