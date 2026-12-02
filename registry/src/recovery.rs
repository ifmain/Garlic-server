use crate::snapshot;
use age::x25519;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rusqlite::{Connection, OpenFlags};
use std::{error::Error, fs, io::Write, path::Path};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub fn encrypted_database(
    db: &mut Connection,
    scope: Uuid,
    admin: &x25519::Recipient,
    signer: &SigningKey,
) -> Result<Vec<u8>> {
    let tx = db.transaction()?;
    // SQLite's pager includes committed WAL pages in the serialized image.
    let bytes = tx.serialize("main")?;
    let encrypted = snapshot::seal(
        scope.as_bytes(),
        &bytes,
        signer,
        std::slice::from_ref(admin),
    )?;
    drop(bytes);
    tx.commit()?;
    Ok(encrypted)
}

pub fn restore(
    blob: &[u8],
    scope: Uuid,
    publisher: &VerifyingKey,
    identity: &x25519::Identity,
    target: &Path,
) -> Result<()> {
    let bytes = snapshot::open(scope.as_bytes(), blob, publisher, identity)?;
    if !bytes.starts_with(b"SQLite format 3\0") {
        return Err("not a database snapshot".into());
    }
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut stage = tempfile::NamedTempFile::new_in(dir)?;
    stage.write_all(&bytes)?;
    stage.as_file().sync_all()?;
    {
        let uri = fs::canonicalize(stage.path())?;
        let db = Connection::open_with_flags(uri, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.pragma_update(None, "trusted_schema", false)?;
        // A standalone image can be restored regardless of the live journal mode.
        let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
        let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if mode != "delete"
            || integrity != "ok"
            || db.prepare("PRAGMA foreign_key_check")?.exists([])?
        {
            return Err("database integrity check failed".into());
        }
        db.prepare(
            "SELECT s.id,a.legacy_user_id,d.installation_key FROM subscriptions s
                    LEFT JOIN account_aliases a ON a.subscription_id=s.id
                    LEFT JOIN devices d ON d.subscription_id=s.id LIMIT 0",
        )?;
    }
    stage.as_file().sync_all()?;
    stage.persist_noclobber(target)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
