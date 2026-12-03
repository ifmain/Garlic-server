use garlic_registry::{export::decode_hex, managed_ssh as ssh};
use rusqlite::{Connection, OpenFlags};

fn main() -> ssh::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [op,path,id,exit] if op=="issue-enrollment" => {
            let mut db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            let challenge=ssh::issue(&mut db,&decode_hex(id)?,exit)?;
            println!("{}",challenge.iter().map(|b|format!("{b:02x}")).collect::<String>());
        }
        [op,path,id,key,nonce,exit,installation_sig,ssh_sig] if op=="redeem-enrollment" => {
            let mut db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            ssh::redeem(&mut db,&decode_hex(id)?,&decode_hex(key)?,&decode_hex(nonce)?,exit,&decode_hex(installation_sig)?,&decode_hex(ssh_sig)?)?;
        }
        [op,path,id,exit,targets @ ..] if op=="set-targets" => {
            let mut db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            ssh::set_targets(&mut db,&decode_hex(id)?,exit,targets)?;
        }
        [op,path,id,key,exit] if op=="assign" => {
            let mut db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            ssh::assign(&mut db,&decode_hex(id)?,&decode_hex(key)?,exit)?;
        }
        [op,path,id,exit] if op=="revoke" => {
            let mut db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            ssh::revoke(&mut db,&decode_hex(id)?,exit)?;
        }
        [op,path,exit,managed,actual] if op=="authorized-keys" => {
            if !ssh::managed_user(managed) || actual != managed {
                return Err("managed SSH keys are only for the dedicated account".into());
            }
            let db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            for line in ssh::authorized_lines(&db,exit)? { println!("{line}"); }
        }
        [op,path,exit,managed,reader,exe] if op=="sshd-match" => {
            print!("{}",ssh::managed_match(path,exit,managed,reader,exe)?);
        }
        _ => return Err("usage: registry-ssh set-targets DB INSTALLATION_HEX EXIT IP:PORT... | assign DB INSTALLATION_HEX SSH_KEY_HEX EXIT | revoke DB INSTALLATION_HEX EXIT | authorized-keys DB EXIT MANAGED_ACCOUNT ACTUAL_ACCOUNT | sshd-match DB EXIT MANAGED_ACCOUNT KEY_READER_ACCOUNT REGISTRY_SSH_ABSOLUTE_PATH | issue-enrollment DB INSTALLATION_HEX APPROVED_EXIT | redeem-enrollment DB INSTALLATION_HEX SSH_KEY_HEX NONCE_HEX EXIT INSTALLATION_SIG_HEX SSH_SIG_HEX".into())
    }
    Ok(())
}
