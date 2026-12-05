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
    legacy_devices: BTreeMap<Uuid, BTreeMap<String, Lease>>,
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

impl Devices {
    fn legacy(&self, user: Uuid) -> impl Iterator<Item = &Lease> {
        self.leases.get(&user).into_iter()
            .chain(self.legacy_devices.get(&user).into_iter().flat_map(|leases| leases.values()))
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

    fn read(&self) -> Result<Devices, SessionError> {
        match files::read(&self.path) {
            Err(error) if error.downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) => Ok(Devices::default()),
            other => other,
        }
    }

    pub(crate) fn active_legacy_devices(&self) -> Result<BTreeMap<Uuid, Vec<String>>, SessionError> {
        let state = self.read()?;
        let time = now();
        let mut active: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
        for (user, lease) in state.leases.iter()
            .chain(state.legacy_devices.iter().flat_map(|(user, devices)| {
                devices.values().map(move |lease| (user, lease))
            }))
        {
            if lease.expires_at > time {
                active.entry(*user).or_default().push(lease.device_id.clone());
            }
        }
        Ok(active)
    }

    pub(crate) fn claim(&self, user: Uuid, device: &str) -> Result<Claimed, SessionError> {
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
                let generation = state.legacy(user).find(|lease| lease.device_id == device)
                    .map_or(1, |lease| lease.generation.saturating_add(1));
                state.legacy_devices.retain(|_, leases| {
                    leases.retain(|_, lease| lease.expires_at > time);
                    !leases.is_empty()
                });
                let token = random_secret("")?;
                let expires_at = time + 60;
                let lease = Lease { device_id: device.clone(), generation, token_hash: token_hash(&token), expires_at };
                let primary = state.leases.get(&user);
                let siblings = state.legacy_devices.entry(user).or_default();
                if primary.is_none_or(|old| old.device_id == device || old.expires_at <= time) {
                    siblings.remove(&device);
                    state.leases.insert(user, lease);
                } else {
                    siblings.insert(device.clone(), lease);
                }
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
                let lease = state.leases.get_mut(&user).into_iter()
                    .chain(state.legacy_devices.get_mut(&user).into_iter().flat_map(|leases| leases.values_mut()))
                    .find(|l| l.expires_at > time && l.token_hash == hash)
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
    ) -> Result<Claimed, SessionError> {
        crate::subscription_pairing::require_active_installation(user, installation)?;
        files::edit_or_create(&self.path, || Ok(Devices::default()), |state| {
            let time = now();
            state.installation_leases.retain(|_, lease| lease.expires_at > time);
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
    ) -> Result<Option<[u8; 32]>, SessionError> {
        let state = self.read()?;
        let hash = token_hash(token);
        let time = now();
        match state.installation_leases.get(&hash) {
            Some(lease) if lease.user == user && lease.expires_at > time => Ok(Some(lease.installation)),
            None if !is_installation_lease(token)
                && (!require_legacy || state.legacy(user)
                    .any(|lease| lease.token_hash == hash && lease.expires_at > time)) => Ok(None),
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
            if state.leases.values()
                .chain(state.legacy_devices.values().flat_map(|leases| leases.values()))
                .any(|lease| lease.token_hash == hash)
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
