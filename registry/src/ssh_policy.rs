//! Operator-supplied, narrowly scoped policy for managed keys only.
use super::{Result, SCHEMA, enrollment::ENROLLMENT};
use rusqlite::{Connection, TransactionBehavior, params};
use std::{collections::BTreeSet, net::{IpAddr, SocketAddr}};

const MAX_TARGETS: usize = 8;

pub fn valid_exit(exit: &str) -> bool {
    (1..=128).contains(&exit.len()) && exit.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn usable(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip != ip.to_canonical() {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !ip.is_private() && !ip.is_link_local() && !ip.is_broadcast()
                && a != 0 && a < 240 && !(a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(ip) => !ip.is_unique_local() && !ip.is_unicast_link_local(),
    }
}

fn authority(value: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = value.parse().map_err(|_| "expected a canonical numeric IP:port target")?;
    if addr.port() == 0 || addr.to_string() != value || !usable(addr.ip())
        || matches!(addr, SocketAddr::V6(v) if v.scope_id()!=0 || v.flowinfo()!=0)
    {
        return Err("invalid managed SSH target".into());
    }
    Ok(addr)
}

pub fn set_targets(
    db: &mut Connection, id: &[u8; 32], exit: &str, input: &[String],
) -> Result<()> {
    if !valid_exit(exit) || !(1..=MAX_TARGETS).contains(&input.len()) {
        return Err("expected exact exit and 1–8 explicitly approved targets".into());
    }
    let targets = input.iter().map(|s| authority(s)).collect::<Result<BTreeSet<_>>>()?;
    if targets.len() != input.len() {
        return Err("duplicate approved SSH target".into());
    }
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    tx.execute_batch(ENROLLMENT)?;
    let active: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE installation_key=?1 AND revoked_at IS NULL)",
        [id], |row| row.get(0),
    )?;
    if !active {
        return Err("installation is not active".into());
    }
    tx.execute("DELETE FROM managed_ssh_targets WHERE installation_key=?1 AND exit_id=?2", params![id, exit])?;
    for target in targets {
        tx.execute("INSERT INTO managed_ssh_targets VALUES (?1,?2,?3)", params![id, exit, target.to_string()])?;
    }
    // Proofs collected for an earlier approval must not be redeemable.
    tx.execute("DELETE FROM managed_ssh_enrollment WHERE installation_key=?1 AND exit_id=?2", params![id, exit])?;
    tx.commit()?;
    Ok(())
}

pub(super) fn approved(db: &Connection, id: &[u8;32], exit: &str) -> Result<bool> {
    Ok(valid_exit(exit) && db.query_row(
        "SELECT EXISTS(SELECT 1 FROM managed_ssh_targets WHERE installation_key=?1 AND exit_id=?2)",
        params![id, exit], |row| row.get::<_, bool>(0),
    )?)
}

fn grants(db: &Connection, exit: &str) -> Result<Vec<(Vec<u8>, Vec<SocketAddr>)>> {
    if !valid_exit(exit) {
        return Err("invalid managed SSH exit".into());
    }
    let installed: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='managed_ssh_targets' AND type='table')",
        [], |r| r.get(0),
    )?;
    if !installed { return Ok(Vec::new()); }
    let mut q = db.prepare(
        "SELECT a.public_key, p.authority FROM active_ssh_exits a JOIN managed_ssh_targets p
         ON p.installation_key=a.installation_key AND p.exit_id=a.exit_id
         WHERE a.exit_id=?1 ORDER BY a.installation_key, p.authority",
    )?;
    let mut rows = q.query([exit])?;
    let mut out: Vec<(Vec<u8>, Vec<SocketAddr>)> = Vec::new();
    while let Some(row) = rows.next()? {
        let public: Vec<u8> = row.get(0)?;
        if public.len() != 32 { return Err("invalid managed SSH public key".into()); }
        let target = authority(&row.get::<_, String>(1)?)?;
        if let Some((_, targets)) = out.last_mut().filter(|(k, _)| k == &public) {
            if targets.len() == MAX_TARGETS { return Err("too many approved SSH targets".into()); }
            targets.push(target);
        } else {
            out.push((public, vec![target]));
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(super) fn keys(db: &Connection, exit: &str) -> Result<Vec<Vec<u8>>> {
    Ok(grants(db, exit)?.into_iter().map(|(key, _)| key).collect())
}

/// Every key line includes one or more exact permitopen clauses. Never
/// render a broad or partial set even when a migrated policy is corrupt.
pub fn authorized_lines(db: &Connection, exit: &str) -> Result<Vec<String>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    Ok(grants(db, exit)?.into_iter().map(|(public, targets)| {
        let mut wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
        wire.extend(public);
        let policy = targets.iter().map(|s| format!(",permitopen=\"{s}\"")).collect::<String>();
        format!("restrict,port-forwarding,command=\"/bin/false\"{policy} ssh-ed25519 {}", STANDARD.encode(wire))
    }).collect())
}

fn safe_user(user: &str) -> bool {
    (1..=32).contains(&user.len()) && user != "root"
        && user.as_bytes()[0].is_ascii_lowercase()
        && user.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

pub fn managed_user(user: &str) -> bool {
    safe_user(user) && user.starts_with("garlic-ssh-managed")
}

fn safe_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 512 && path != "/"
        && path[1..].split('/').all(|piece| !piece.is_empty() && piece != "." && piece != "..")
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
}

/// Append after global directives and before other Match blocks. The account
/// must be dedicated to registry auth; this never changes anyone else's config.
pub fn managed_match(db: &str, exit: &str, user: &str, reader: &str, executable: &str) -> Result<String> {
    if !valid_exit(exit) || !managed_user(user) || !safe_user(reader)
        || reader == user || !safe_path(db) || !safe_path(executable) {
        return Err("invalid dedicated managed SSH account, exit or absolute provider path".into());
    }
    use std::fmt::Write;
    let mut out = String::new();
    writeln!(out, "# Dedicated managed SSH only; see registry/SSH_RESERVE.md.")?;
    writeln!(out, "Match User {user}")?;
    writeln!(out, "    AuthorizedKeysFile none")?;
    writeln!(out, "    AuthorizedKeysCommand {executable} authorized-keys {db} {exit} {user} %u")?;
    writeln!(out, "    AuthorizedKeysCommandUser {reader}")?;
    for rule in [
        "PubkeyAuthentication yes",
        "PubkeyAcceptedAlgorithms ssh-ed25519",
        "AuthenticationMethods publickey",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "AllowTcpForwarding local",
        "PermitListen none",
        "AllowStreamLocalForwarding no",
        "GatewayPorts no",
        "AllowAgentForwarding no",
        "X11Forwarding no",
        "PermitTTY no",
        "PermitTunnel no",
        "MaxSessions 0",
    ] {
        writeln!(out, "    {rule}")?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_limits_only_the_dedicated_account_and_rejects_option_injection() -> Result<()> {
        let text = managed_match("/tmp/fixture.db", "exit-fixture", "garlic-ssh-managed-lab",
            "key-reader", "/tmp/registry-ssh")?;
        assert_eq!(text.lines().filter(|line|line.starts_with("Match ")).collect::<Vec<_>>(),
            ["Match User garlic-ssh-managed-lab"]);
        for line in ["AuthorizedKeysFile none", "AllowTcpForwarding local", "PermitListen none",
            "AllowStreamLocalForwarding no", "MaxSessions 0", "PasswordAuthentication no",
            "PubkeyAcceptedAlgorithms ssh-ed25519"] {
            assert!(text.lines().any(|r| r.trim() == line));
        }
        assert!(text.contains("authorized-keys /tmp/fixture.db exit-fixture garlic-ssh-managed-lab %u"));
        for (path, user, exe) in [
            ("/tmp/file.db", "manual-reserve", "/tmp/registry-ssh"),
            ("/tmp/file.db", "root", "/tmp/registry-ssh"),
            ("/tmp/one%u", "garlic-ssh-managed", "/tmp/registry-ssh"),
            ("/tmp/new\nline.db", "garlic-ssh-managed", "/tmp/registry-ssh"),
            ("/tmp/file.db", "garlic-ssh-managed", "/tmp/../registry-ssh"),
        ] {
            assert!(managed_match(path, "exit-fixture", user, "key-reader", exe).is_err());
        }
        Ok(())
    }

    #[test]
    fn numeric_policy_denies_special_addresses_and_broad_specs() {
        for bad in ["example.invalid:443", "*:443", "192.0.2.1:*", "192.0.2.1:0",
                    "127.0.0.1:80", "10.0.0.1:443", "0.0.0.1:443",
                    "169.254.169.254:443", "100.64.0.1:443", "224.0.0.1:443",
                    "[::ffff:192.0.2.1]:443", "[fe80::1%2]:443", "[::1]:443",
                    "192.0.2.1:443\""] {
            assert!(authority(bad).is_err(), "{bad}");
        }
        assert!(authority("192.0.2.1:443").is_ok());
        assert!(authority("[2001:db8::1]:443").is_ok());
    }
}
