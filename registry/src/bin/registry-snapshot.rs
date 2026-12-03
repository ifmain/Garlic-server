use age::{secrecy::ExposeSecret, x25519};
use ed25519_dalek::{SigningKey, VerifyingKey};
use garlic_registry::{export, snapshot};
use rusqlite::{Connection, OpenFlags};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::Path,
};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn run(args: &[String]) -> Result<()> {
    match args {
        [op,db,node,state] if op=="maintenance" => {
            let enabled = match state.as_str() {
                "on" => true,
                "off" => false,
                _ => return Err("expected maintenance DB NODE on|off".into()),
            };
            let mut db=Connection::open_with_flags(db,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            garlic_registry::maintenance::set(&mut db,node,enabled)?;
            println!("{}",serde_json::to_string(&garlic_registry::maintenance::nodes(&db)?)?);
        }
        [op] if op=="new-recipient" => {
            let identity=x25519::Identity::generate();
            println!("{}",serde_json::json!({"public":identity.to_public().to_string(),"secret":identity.to_string().expose_secret()}));
        }
        [op,db,scope,recipient,signer,out] if op=="export" || op=="backup-db" || op=="export-status" => {
            let seed:[u8;32]=fs::read(signer)?.try_into().map_err(|_| "expected 32-byte signing seed")?;
            let signer=SigningKey::from_bytes(&seed);
            let mut db=Connection::open_with_flags(db,OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let recipient=recipient.parse().map_err(|_| "invalid administrator recipient")?;
            if op!="export" {
                let scope=Uuid::parse_str(scope)?;
                let blob=if op=="export-status" {
                    export::node_status(&mut db,scope,&recipient,&signer)?
                } else {
                    garlic_registry::recovery::encrypted_database(&mut db,scope,&recipient,&signer)?
                };
                let mut file=fs::File::create_new(out)?;
                file.write_all(&blob)?;
                file.sync_all()?;
                return Ok(());
            }
            let objects=export::objects(&mut db,Uuid::parse_str(scope)?,&recipient,&signer)?;
            // Require a fresh directory so interrupted jobs cannot reuse old objects.
            let dir=Path::new(out);
            fs::create_dir(dir)?;
            for obj in objects {
                let mut file=fs::File::create_new(dir.join(obj.scope.simple().to_string()))?;
                file.write_all(&obj.ciphertext)?;
                file.sync_all()?;
            }
            println!("{}",signer.verifying_key().to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>());
        }
        [op,scope,publisher,file,tail @ ..] if (op=="open" && tail.is_empty()) || (op=="restore-db" && tail.len()==1) => {
            let mut key=String::new();
            io::stdin().lock().take(256).read_to_string(&mut key)?;
            let identity=key.trim().parse().map_err(|_| "invalid decryption identity")?;
            let publisher=VerifyingKey::from_bytes(&export::decode_hex(publisher)?)?;
            if op=="restore-db" {
                return garlic_registry::recovery::restore(&fs::read(file)?,Uuid::parse_str(scope)?,&publisher,&identity,Path::new(&tail[0]));
            }
            let data=snapshot::open(Uuid::parse_str(scope)?.as_bytes(),&fs::read(file)?,&publisher,&identity)?;
            io::stdout().write_all(&data)?;
        }
        _ => return Err("expected maintenance DB NODE on|off | new-recipient | export DB ADMIN_SCOPE RECIPIENT SIGNING_KEY NEW_DIRECTORY | backup-db DB ADMIN_SCOPE RECIPIENT SIGNING_KEY NEW_CIPHERTEXT | open SCOPE PUBLISHER CIPHERTEXT | restore-db SCOPE PUBLISHER CIPHERTEXT NEW_DB (identity on stdin for open/restore-db)".into()),
    }
    Ok(())
}
fn main() -> Result<()> {
    run(&env::args().skip(1).collect::<Vec<_>>())
}
