use crate::{
    accounts::{now, random_secret, token_hash},
    files,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use garlic_relay_session::SessionError;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Default, Deserialize, Serialize)]
struct Devices {
    leases: BTreeMap<Uuid, Lease>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    installation_leases: BTreeMap<String, InstallationLease>,
}

#[derive(Deserialize, Serialize)]
struct Lease {
    device_id: String,
    generation: u64,
    token_hash: String,
    expires_at: u64,
}

#[derive(Deserialize, Serialize)]
struct InstallationLease {
    user: Uuid,
    installation: [u8; 32],
    expires_at: u64,
}

pub(crate) struct LeaseGroup {
    pub users: Vec<Uuid>,
    pub active: Vec<[u8; 32]>,
}

impl LeaseGroup {
    fn includes(&self, user: Uuid) -> bool { self.users.contains(&user) }

    fn current_installation(&self, state: &Devices, time: u64) -> Option<[u8; 32]> {
        state.installation_leases.values()
            .filter(|lease| self.includes(lease.user) && lease.expires_at > time && self.active.contains(&lease.installation))
            .map(|lease| lease.installation).min()
    }

    fn legacy_active(&self, state: &Devices, time: u64) -> bool {
        self.users.iter().any(|id| state.leases.get(id).is_some_and(|lease| lease.expires_at > time))
    }
}

const INSTALLATION_LEASE_PREFIX: &str = "gd_";

pub(crate) fn is_installation_lease(token: &str) -> bool {
    token.starts_with(INSTALLATION_LEASE_PREFIX)
}

#[derive(Serialize)]
pub struct Claimed {
    pub device_id: String,
    pub generation: u64,
    pub token: String,
    pub expires_at: u64,
}

#[derive(Debug)]
pub enum DeviceError {
    Invalid,
    InUse,
    Revoked,
}
impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "device_authorization_failed",
            Self::InUse => "device_in_use",
            Self::Revoked => "device_not_authorized",
        })
    }
}
impl Error for DeviceError {}

pub struct DeviceStore {
    path: PathBuf,
}
impl DeviceStore {
    pub fn for_accounts(path: &Path) -> Self {
        Self {
            path: path.with_extension("devices.json"),
        }
    }

    pub fn claim(&self, user: Uuid, device: &str, takeover: bool) -> Result<Claimed, SessionError> {
        self.claim_legacy(user, device, takeover, None)
    }

    pub(crate) fn claim_legacy(
        &self, user: Uuid, device: &str, takeover: bool, group: Option<&LeaseGroup>,
    ) -> Result<Claimed, SessionError> {
        let device = Uuid::parse_str(device)
            .ok()
            .filter(|id| !id.is_nil())
            .ok_or(DeviceError::Invalid)?
            .to_string();
        files::edit_or_create(
            &self.path,
            || Ok(Devices::default()),
            |state| {
                let time = now();
                let previous = state.leases.get(&user);
                if !takeover && (previous.is_some_and(|l| l.expires_at > time)
                    || group.is_some_and(|group| group.legacy_active(state, time)
                        || group.current_installation(state, time).is_some()))
                {
                    return Err(DeviceError::InUse.into());
                }
                let generation = previous.map_or(1, |l| l.generation.saturating_add(1));
                if let Some(group) = group {
                    state.leases.retain(|id, _| !group.includes(*id));
                    state.installation_leases.retain(|_, lease| !group.includes(lease.user));
                }
                let token = random_secret("")?;
                let expires_at = time + 60;
                state.leases.insert(
                    user,
                    Lease {
                        device_id: device.clone(),
                        generation,
                        token_hash: token_hash(&token),
                        expires_at,
                    },
                );
                Ok(Claimed {
                    device_id: device,
                    generation,
                    token,
                    expires_at,
                })
            },
        )
    }

    pub fn update(&self, user: Uuid, token: &str, release: bool) -> Result<(), SessionError> {
        let hash = token_hash(token);
        files::edit_or_create(
            &self.path,
            || Ok(Devices::default()),
            |state| {
                let time = now();
                let lease = state
                    .leases
                    .get_mut(&user)
                    .filter(|l| l.expires_at > time && l.token_hash == hash)
                    .ok_or(DeviceError::InUse)?;
                lease.expires_at = if release { 0 } else { time + 60 };
                Ok(())
            },
        )
    }

    pub(crate) fn claim_installation(
        &self,
        user: Uuid,
        device: Uuid,
        installation: [u8; 32],
        group: &LeaseGroup,
        takeover: bool,
    ) -> Result<Claimed, SessionError> {
        files::edit_or_create(&self.path, || Ok(Devices::default()), |state| {
            let time = now();
            if !group.active.contains(&installation) {
                return Err(DeviceError::Revoked.into());
            }
            state.installation_leases.retain(|_, lease| lease.expires_at > time);
            if !takeover && (group.legacy_active(state, time) || group.current_installation(state, time)
                .is_some_and(|other| other != installation))
            {
                return Err(DeviceError::InUse.into());
            }
            if takeover {
                state.leases.retain(|id, _| !group.includes(*id));
                state.installation_leases.retain(|_, lease| !group.includes(lease.user) || lease.installation == installation);
            }
            let token = random_secret(INSTALLATION_LEASE_PREFIX)?;
            let expires_at = time + 60;
            state.installation_leases.insert(token_hash(&token), InstallationLease {
                user,
                installation,
                expires_at,
            });
            Ok(Claimed { device_id: device.to_string(), generation: 1, token, expires_at })
        })
    }

    pub(crate) fn installation(
        &self,
        user: Uuid,
        token: &str,
        require_legacy: bool,
        group: Option<&LeaseGroup>,
    ) -> Result<Option<[u8; 32]>, SessionError> {
        let state: Devices = match files::read(&self.path) {
            Ok(state) => state,
            Err(error) if error.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => Devices::default(),
            Err(error) => return Err(error),
        };
        let hash = token_hash(token);
        let time = now();
        match state.installation_leases.get(&hash) {
            Some(lease) if lease.user == user && lease.expires_at > time => {
                if let Some(group) = group {
                    if !group.active.contains(&lease.installation) { return Err(DeviceError::Revoked.into()); }
                    if group.legacy_active(&state, time)
                        || group.current_installation(&state, time) != Some(lease.installation)
                    {
                        return Err(DeviceError::InUse.into());
                    }
                }
                Ok(Some(lease.installation))
            }
            None if !is_installation_lease(token)
                && (!require_legacy || state.leases.get(&user)
                    .is_some_and(|lease| lease.token_hash == hash && lease.expires_at > time
                        && group.is_none_or(|group| {
                            !state.leases.iter().any(|(id, other)| *id < user && group.includes(*id) && other.expires_at > time)
                        }))) => Ok(None),
            _ => Err(DeviceError::InUse.into()),
        }
    }

    /// Preserve an existing lease during an operator-controlled upgrade.
    /// The installed device must already belong to this subscription.
    pub fn bind_existing_installation(
        &self,
        user: Uuid,
        installation: [u8; 32],
        hash: &str,
    ) -> Result<(), SessionError> {
        if !URL_SAFE_NO_PAD.decode(hash).is_ok_and(|bytes| bytes.len() == 32) {
            return Err(DeviceError::Invalid.into());
        }
        crate::subscription_pairing::require_active_installation(user, installation)?;
        files::edit_or_create(&self.path, || Ok(Devices::default()), |state| {
            if state.leases.values().any(|lease| lease.token_hash == hash)
                || state.installation_leases.get(hash)
                    .is_some_and(|lease| lease.user != user || lease.installation != installation)
            {
                return Err(DeviceError::InUse.into());
            }
            state.installation_leases.insert(hash.to_owned(), InstallationLease {
                user,
                installation,
                expires_at: now() + 60,
            });
            Ok(())
        })
    }

    pub(crate) fn update_installation(&self, user: Uuid, token: &str, release: bool) -> Result<(), SessionError> {
        files::edit_or_create(&self.path, || Ok(Devices::default()), |state| {
            let time = now();
            let hash = token_hash(token);
            let lease = state.installation_leases.get_mut(&hash)
                .filter(|lease| lease.user == user && lease.expires_at > time)
                .ok_or(DeviceError::InUse)?;
            if release {
                state.installation_leases.remove(&hash);
            } else {
                lease.expires_at = time + 60;
            }
            Ok(())
        })
    }
}
