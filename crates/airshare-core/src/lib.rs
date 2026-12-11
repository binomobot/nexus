//! NEXUS AirShare orchestrator.
//!
//! Ties discovery, identity, security, transport, and transfer together
//! into a high-level, UI-agnostic workflow API.

use nexus_core::{DeviceId, NexusError, NexusResult};

/// High-level AirShare API (prototype).
#[derive(Debug)]
pub struct AirshareCore {
    pub device_id: DeviceId,
}

impl AirshareCore {
    /// Create a new AirshareCore for the given device id.
    pub fn new(device_id: DeviceId) -> Self {
        Self { device_id }
    }

    /// Discover nearby devices (prototype: returns empty list until
    /// nexus-discovery is wired to real mDNS).
    pub async fn discover_devices(&self) -> NexusResult<Vec<nexus_core::DeviceInfo>> {
        Ok(vec![])
    }

    /// Initiate pairing with a remote device (prototype stub).
    pub async fn pair_with(&self, _peer_id: DeviceId) -> NexusResult<()> {
        Err(NexusError::PairingFailed(
            "pairing not yet wired in prototype".into(),
        ))
    }

    /// Send a file to a trusted device (prototype stub).
    pub async fn send_file(&self, _peer_id: DeviceId, _path: &std::path::Path) -> NexusResult<u64> {
        Err(NexusError::TransferFailed(
            "send_file not yet wired in prototype".into(),
        ))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AirshareError {
    #[error("NEXUS error: {0}")]
    Nexus(#[from] NexusError),
}
