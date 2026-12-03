//! Local operator tool. It never issues, prints or accepts a proxy credential.
use garlic_registry::{export::decode_hex, http_reserve};
use rusqlite::{Connection, OpenFlags};

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [op, path] if op == "install-schema" => {
            let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            http_reserve::install_schema(&db)?;
        }
        [op, path, installation, audience] if matches!(op.as_str(), "allow" | "revoke") => {
            let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            let key = decode_hex(installation)?;
            if op == "allow" {
                http_reserve::allow_access(&db, &key, audience)?;
            } else {
                http_reserve::revoke_access(&db, &key, audience)?;
            }
        }
        _ => return Err(
            "usage: registry-http-reserve install-schema DB | allow DB INSTALLATION_HEX AUDIENCE | revoke DB INSTALLATION_HEX AUDIENCE"
                .into(),
        ),
    }
    Ok(())
}
