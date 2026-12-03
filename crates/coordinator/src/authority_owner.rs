//! Opt-in failover between processes sharing the *same* authoritative volume.
//!
//! This is not a replication mechanism. A multi-host deployment must first fence
//! the old host and exclusively attach the same durable block volume to its
//! successor. Independent copies, asynchronously mirrored directories, and
//! network filesystems with SQLite WAL are not supported. The shared directory
//! and lock files are operator-owned and must never be replaced while running.
use garlic_relay_session::SessionError;
use std::{
    env,
    fs::{self, File, TryLockError},
    path::Path,
    sync::OnceLock,
    time::Duration,
};

// Keep the fences until OS process exit, including if serve() returns while old
// TLS tasks, blocking operations, or storage workers are still being drained.
static LIFETIME_FENCES: OnceLock<[File; 2]> = OnceLock::new();

fn open(path: &Path) -> Result<File, SessionError> {
    Ok(fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?)
}

#[cfg(target_os = "linux")]
fn require_local_block_fs(root: &Path) -> Result<(), SessionError> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let path = CString::new(root.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is a NUL-terminated C string; on success statfs initialized info.
    if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let kind = unsafe { info.assume_init() }.f_type as u32;
    match kind {
        // ext family, XFS, btrfs. Deny network filesystems and tmpfs.
        0xef53 | 0x58465342 | 0x9123683e => Ok(()),
        _ => Err("standby mode requires an ext, XFS, or btrfs local block filesystem".into()),
    }
}

#[cfg(not(target_os = "linux"))]
fn require_local_block_fs(_root: &Path) -> Result<(), SessionError> {
    Err("standby mode is only supported on Linux".into())
}

#[cfg(unix)]
fn same_device(root: &Path, metadata: &fs::Metadata) -> Result<bool, SessionError> {
    use std::os::unix::fs::MetadataExt;
    Ok(metadata.dev() == fs::metadata(root)?.dev() && metadata.nlink() == 1)
}

#[cfg(not(unix))]
fn same_device(_root: &Path, _metadata: &fs::Metadata) -> Result<bool, SessionError> {
    Ok(false)
}

fn member(root: &Path, path: &Path, present: bool) -> Result<(), SessionError> {
    let parent = path.parent().ok_or("state path has no parent")?;
    if fs::canonicalize(parent)? != root {
        return Err("authority state files must be direct members of the shared directory".into());
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && same_device(root, &meta)? => Ok(()),
        Ok(_) => Err("authority state must use regular files on the same filesystem".into()),
        Err(err) if !present && err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

async fn wait_exclusive(file: &File) -> Result<(), SessionError> {
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => tokio::time::sleep(Duration::from_millis(150)).await,
            Err(TryLockError::Error(err)) => return Err(err.into()),
        }
    }
}

#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct IdentityBinding {
    origin: String,
    state: String,
    accounts: String,
    keys: String,
    registry: String,
    role: String,
    require_device: bool,
}

fn name(path: &Path) -> Result<String, SessionError> {
    path.file_name()
        .and_then(|part| part.to_str())
        .map(str::to_owned)
        .ok_or_else(|| "authority state needs UTF-8 filenames".into())
}

pub(super) async fn acquire(
    state: &Path,
    accounts: &Path,
    keys: &Path,
    public: &str,
    role: &str,
    require_device: bool,
    remote: bool,
) -> Result<Option<File>, SessionError> {
    let state_lock = state.with_extension("authority.lock");
    let Some(dir) = env::var_os("GARLIC_AUTHORITY_STANDBY_DIR") else {
        let guard = open(&state_lock)?;
        guard.try_lock().map_err(|_| "another coordinator already owns this state")?;
        return Ok(Some(guard));
    };
    if remote {
        return Err("standby mode is only valid on the account authority, not forwarding nodes".into());
    }
    let root = fs::canonicalize(dir)?;
    require_local_block_fs(&root)?;
    let registry = env::var_os("GARLIC_SUBSCRIPTION_DB")
        .ok_or("standby mode requires the current subscription registry")?;
    member(&root, state, false)?;
    let authority = state.with_extension("authority.json");
    let cluster_lock = root.join(".garlic-authority-active.lock");
    let binding_path = root.join(".garlic-authority-volume.json");
    member(&root, &state_lock, false)?;
    member(&root, &cluster_lock, false)?;
    member(&root, &binding_path, false)?;
    let cluster_guard = open(&cluster_lock)?;
    wait_exclusive(&cluster_guard).await?;
    let state_guard = open(&state_lock)?;
    wait_exclusive(&state_guard).await?;

    // Check both the authority identity and actual account/subscription data
    // under the locks. A missing volume or unseeded replica never mints users
    // or a new issuer on this path.
    let registry = Path::new(&registry);
    let devices = accounts.with_extension("devices.json");
    member(&root, accounts, true)?;
    member(&root, keys, true)?;
    member(&root, registry, true)?;
    member(&root, &authority, true)?;
    member(&root, &devices, false)?;
    let names = [accounts, keys, registry, &devices, state, &authority, &state_lock, &cluster_lock, &binding_path];
    let distinct = names.iter().map(|p| p.file_name()).collect::<std::collections::BTreeSet<_>>();
    if distinct.len() != names.len() {
        return Err("authority data and coordination files must be distinct".into());
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut path = registry.as_os_str().to_os_string();
        path.push(suffix);
        member(&root, Path::new(&path), false)?;
    }

    // A standby with mismatched files or endpoint must refuse promotion
    // rather than silently opening a different set of accounts on the volume.
    let binding = IdentityBinding {
        origin: garlic_relay_session::endpoint::NodeEndpoint::new(public)?
            .url()
            .as_str()
            .into(),
        state: name(state)?,
        accounts: name(accounts)?,
        keys: name(keys)?,
        registry: name(registry)?,
        role: role.to_owned(),
        require_device,
    };
    match crate::files::read::<IdentityBinding>(&binding_path) {
        Ok(existing) if existing == binding => {}
        Ok(_) => return Err("authority configuration does not match the provisioned volume".into()),
        Err(err) if err.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {
            crate::files::create(&binding_path, &binding)?;
        }
        Err(err) => return Err(err),
    }

    LIFETIME_FENCES
        .set([cluster_guard, state_guard])
        .map_err(|_| "only one standby-enabled authority is supported per process")?;
    Ok(None)
}
