//! NEXUS device registry: trusted devices, identities, and permissions.
//!
//! Prototype implementation uses a JSON file on disk. The production
//! implementation will migrate to SQLite (nexus-registry) without changing
//! the public API.

use nexus_core::{DeviceId, NexusError, NexusResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// A trusted device recorded in the local registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub id: DeviceId,
    pub name: String,
    pub public_key_bytes: [u8; 32],
    pub certificate_fingerprint: [u8; 32],
    pub trusted_at: u64,
    pub permissions: DevicePermissions,
    pub revoked: bool,
}

/// Permissions granted to a trusted device.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DevicePermissions {
    pub can_send_files: bool,
    pub can_receive_files: bool,
    pub can_pair: bool,
}

impl Default for TrustedDevice {
    fn default() -> Self {
        unreachable!("TrustedDevice must be constructed explicitly")
    }
}

/// Serialize a DeviceId as a lowercase hex string (64 chars).
fn device_id_to_hex(id: &DeviceId) -> String {
    let mut s = String::with_capacity(64);
    for b in id.as_bytes() {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Parse a lowercase hex string back into a DeviceId.
fn hex_to_device_id(s: &str) -> NexusResult<DeviceId> {
    let bytes: Result<Vec<u8>, _> = s
        .as_bytes()
        .chunks(2)
        .map(|c| {
            u8::from_str_radix(std::str::from_utf8(c).unwrap_or("00"), 16)
        })
        .collect();
    let bytes = bytes.map_err(|e| NexusError::Serialization(format!("invalid hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(NexusError::Serialization(
            "device id must be 32 bytes (64 hex chars)".into(),
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(DeviceId::from_bytes(arr))
}

/// Wrapper for serializing the registry as a list of (hex_id, device) pairs,
/// since JSON object keys must be strings and DeviceId is a byte array.
#[derive(Debug, Serialize, Deserialize)]
struct RegistryEntry(String, TrustedDevice);

/// File-based registry store (prototype). Production uses SQLite.
#[derive(Debug)]
pub struct Registry {
    path: PathBuf,
    devices: HashMap<DeviceId, TrustedDevice>,
}

impl Registry {
    /// Open or create a registry at the given path.
    pub fn open(path: &Path) -> NexusResult<Self> {
        let devices = if path.exists() {
            let data = std::fs::read_to_string(path).map_err(|e| NexusError::Io(e))?;
            if data.trim().is_empty() {
                HashMap::new()
            } else {
                let entries: Vec<RegistryEntry> =
                    serde_json::from_str(&data).map_err(|e| NexusError::Serialization(e.to_string()))?;
                entries
                    .into_iter()
                    .map(|RegistryEntry(hex, dev)| {
                        let id = hex_to_device_id(&hex)?;
                        Ok((id, dev))
                    })
                    .collect::<NexusResult<HashMap<_, _>>>()?
            }
        } else {
            HashMap::new()
        };
        Ok(Self {
            path: path.to_path_buf(),
            devices,
        })
    }

    /// Persist the registry to disk.
    pub fn save(&self) -> NexusResult<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| NexusError::Io(e))?;
        }
        let entries: Vec<RegistryEntry> = self
            .devices
            .iter()
            .map(|(id, dev)| RegistryEntry(device_id_to_hex(id), dev.clone()))
            .collect();
        let data = serde_json::to_string_pretty(&entries)
            .map_err(|e| NexusError::Serialization(e.to_string()))?;
        std::fs::write(&self.path, data).map_err(|e| NexusError::Io(e))
    }

    /// Add or update a trusted device.
    pub fn add_trusted(&mut self, device: TrustedDevice) -> NexusResult<()> {
        self.devices.insert(device.id, device);
        self.save()
    }

    /// Revoke trust for a device.
    pub fn revoke(&mut self, id: &DeviceId) -> NexusResult<()> {
        if let Some(device) = self.devices.get_mut(id) {
            device.revoked = true;
        }
        self.save()
    }

    /// Check whether a device is trusted and not revoked.
    pub fn is_trusted(&self, id: &DeviceId) -> bool {
        self.devices
            .get(id)
            .map(|d| !d.revoked)
            .unwrap_or(false)
    }

    /// List all trusted (non-revoked) devices.
    pub fn list_trusted(&self) -> Vec<&TrustedDevice> {
        self.devices.values().filter(|d| !d.revoked).collect()
    }

    /// Get a device by id.
    pub fn get(&self, id: &DeviceId) -> Option<&TrustedDevice> {
        self.devices.get(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core::DeviceId;
    use tempfile::NamedTempFile;

    fn test_device(id_byte: u8) -> TrustedDevice {
        TrustedDevice {
            id: DeviceId::from_bytes([id_byte; 32]),
            name: format!("Device {id_byte}"),
            public_key_bytes: [id_byte; 32],
            certificate_fingerprint: [id_byte; 32],
            trusted_at: 1000,
            permissions: DevicePermissions {
                can_send_files: true,
                can_receive_files: true,
                can_pair: true,
            },
            revoked: false,
        }
    }

    #[test]
    fn registry_add_and_is_trusted() {
        let file = NamedTempFile::new().unwrap();
        let mut reg = Registry::open(file.path()).unwrap();
        let dev = test_device(1);
        assert!(!reg.is_trusted(&dev.id));
        reg.add_trusted(dev.clone()).unwrap();
        assert!(reg.is_trusted(&dev.id));
    }

    #[test]
    fn registry_persists_across_reopen() {
        let file = NamedTempFile::new().unwrap();
        {
            let mut reg = Registry::open(file.path()).unwrap();
            reg.add_trusted(test_device(2)).unwrap();
        }
        let reg2 = Registry::open(file.path()).unwrap();
        assert!(reg2.is_trusted(&DeviceId::from_bytes([2u8; 32])));
    }

    #[test]
    fn registry_revoke() {
        let file = NamedTempFile::new().unwrap();
        let mut reg = Registry::open(file.path()).unwrap();
        reg.add_trusted(test_device(3)).unwrap();
        assert!(reg.is_trusted(&DeviceId::from_bytes([3u8; 32])));
        reg.revoke(&DeviceId::from_bytes([3u8; 32])).unwrap();
        assert!(!reg.is_trusted(&DeviceId::from_bytes([3u8; 32])));
    }

    #[test]
    fn registry_list_trusted_excludes_revoked() {
        let file = NamedTempFile::new().unwrap();
        let mut reg = Registry::open(file.path()).unwrap();
        reg.add_trusted(test_device(4)).unwrap();
        reg.add_trusted(test_device(5)).unwrap();
        reg.revoke(&DeviceId::from_bytes([4u8; 32])).unwrap();
        let trusted = reg.list_trusted();
        assert_eq!(trusted.len(), 1);
        assert_eq!(trusted[0].id, DeviceId::from_bytes([5u8; 32]));
    }

    #[test]
    fn registry_get_nonexistent() {
        let file = NamedTempFile::new().unwrap();
        let reg = Registry::open(file.path()).unwrap();
        assert!(reg.get(&DeviceId::from_bytes([99u8; 32])).is_none());
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("NEXUS error: {0}")]
    Nexus(#[from] NexusError),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(String),
}
