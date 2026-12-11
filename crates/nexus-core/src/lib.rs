//! NEXUS core types, events, and configuration.
//!
//! This crate has no network, UI, or platform dependencies so it can be
//! reused by any future client (Windows, Android, Linux, macOS).

use serde::{Deserialize, Serialize};
use std::fmt;

/// Protocol version negotiated between peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    /// Current NEXUS protocol version.
    pub const CURRENT: ProtocolVersion = ProtocolVersion(1);
}

/// Unique, cryptographically derived identifier for a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 32]);

impl DeviceId {
    /// Create a DeviceId from a raw 32-byte fingerprint.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Create a DeviceId from a hex-encoded string (64 hex chars).
    pub fn from_hex(hex: &str) -> NexusResult<Self> {
        let bytes: Result<Vec<u8>, _> = hex
            .as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap_or("00"), 16))
            .collect();
        let bytes = bytes
            .map_err(|e| NexusError::Serialization(format!("invalid hex: {e}")))?;
        if bytes.len() != 32 {
            return Err(NexusError::Serialization(
                "device id must be 32 bytes (64 hex chars)".into(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(DeviceId::from_bytes(arr))
    }

    /// Return the raw 32-byte fingerprint.
    pub fn as_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Short human-readable rendering (first 16 hex chars).
    pub fn short_display(&self) -> String {
        let mut s = String::with_capacity(16);
        for &b in &self.0[..8] {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

/// Operating system of a remote device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OsKind {
    Windows,
    Android,
    Linux,
    MacOS,
    Unknown,
}

/// Capabilities a device advertises during discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Capabilities {
    pub file_transfer: bool,
    pub folder_transfer: bool,
    pub text_sharing: bool,
    pub image_sharing: bool,
    pub clipboard_sync: bool,
    pub gesture_input: bool,
    pub remote_control: bool,
}

impl Capabilities {
    /// Baseline capabilities advertised by the AirShare MVP.
    pub fn airshare_mvp() -> Self {
        Self {
            file_transfer: true,
            folder_transfer: false,
            text_sharing: true,
            image_sharing: true,
            clipboard_sync: false,
            gesture_input: false,
            remote_control: false,
        }
    }
}

/// Static information about a discovered or known device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: DeviceId,
    pub name: String,
    pub os: OsKind,
    pub capabilities: Capabilities,
    pub address: String, // IP:port or socket address
    pub trusted: bool,
}

/// NEXUS application-level events (UI-agnostic).
#[derive(Debug, Clone)]
pub enum NexusEvent {
    DeviceDiscovered(DeviceInfo),
    DeviceLost(DeviceId),
    PairingRequested(DeviceId),
    PairingCompleted(DeviceId),
    PairingFailed(DeviceId, String),
    TrustRevoked(DeviceId),
    TransferStarted {
        transfer_id: u64,
        peer: DeviceId,
        file_name: String,
        size: u64,
    },
    TransferProgress {
        transfer_id: u64,
        bytes_transferred: u64,
        total: u64,
    },
    TransferCompleted {
        transfer_id: u64,
        peer: DeviceId,
    },
    TransferFailed {
        transfer_id: u64,
        error: String,
    },
    TransferCancelled {
        transfer_id: u64,
    },
}

/// Core configuration for a NEXUS node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NexusConfig {
    pub device_name: String,
    pub listen_port: u16,
    pub discovery_enabled: bool,
    pub max_transfer_size_bytes: u64,
    pub transfer_timeout_secs: u64,
    pub pairing_timeout_secs: u64,
}

impl Default for NexusConfig {
    fn default() -> Self {
        Self {
            device_name: "NEXUS Device".into(),
            listen_port: 7331,
            discovery_enabled: true,
            max_transfer_size_bytes: 10 * 1024 * 1024 * 1024, // 10 GB
            transfer_timeout_secs: 300,
            pairing_timeout_secs: 60,
        }
    }
}

/// Core error type.
#[derive(Debug, thiserror::Error)]
pub enum NexusError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Cryptographic error: {0}")]
    Crypto(String),
    #[error("Transport error: {0}")]
    Transport(String),
    #[error("Device not found: {0}")]
    DeviceNotFound(DeviceId),
    #[error("Device not trusted: {0}")]
    DeviceNotTrusted(DeviceId),
    #[error("Pairing failed: {0}")]
    PairingFailed(String),
    #[error("Transfer failed: {0}")]
    TransferFailed(String),
    #[error("Invalid protocol version: expected {expected}, got {got}")]
    InvalidProtocolVersion { expected: u16, got: u16 },
    #[error("Path validation rejected: {0}")]
    PathRejected(String),
    #[error("Operation cancelled")]
    Cancelled,
    #[error("Timeout")]
    Timeout,
}

pub type NexusResult<T> = Result<T, NexusError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_short_display() {
        let bytes = [0xabu8; 32];
        let id = DeviceId::from_bytes(bytes);
        let short = id.short_display();
        assert_eq!(short.len(), 16);
        assert_eq!(short, "abababababababab");
    }

    #[test]
    fn device_id_display_full_hex() {
        let bytes = [0x01u8; 32];
        let id = DeviceId::from_bytes(bytes);
        let full = format!("{id}");
        assert_eq!(full.len(), 64);
        assert!(full.starts_with("01010101"));
    }

    #[test]
    fn protocol_version_current() {
        assert_eq!(ProtocolVersion::CURRENT.0, 1);
    }

    #[test]
    fn capabilities_default_none() {
        let caps = Capabilities::default();
        assert!(!caps.file_transfer);
        assert!(!caps.folder_transfer);
        assert!(!caps.text_sharing);
    }

    #[test]
    fn capabilities_airshare_mvp() {
        let caps = Capabilities::airshare_mvp();
        assert!(caps.file_transfer);
        assert!(caps.text_sharing);
        assert!(caps.image_sharing);
        assert!(!caps.folder_transfer);
        assert!(!caps.clipboard_sync);
        assert!(!caps.gesture_input);
        assert!(!caps.remote_control);
    }

    #[test]
    fn device_info_round_trip() {
        let info = DeviceInfo {
            id: DeviceId::from_bytes([42u8; 32]),
            name: "Test PC".into(),
            os: OsKind::Windows,
            capabilities: Capabilities::airshare_mvp(),
            address: "192.168.1.42:7331".into(),
            trusted: false,
        };
        let json = serde_json::to_string(&info).unwrap();
        let parsed: DeviceInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.id, info.id);
        assert_eq!(parsed.name, "Test PC");
        assert!(parsed.trusted == false);
    }

    #[test]
    fn nexus_error_display() {
        let err = NexusError::DeviceNotFound(DeviceId::from_bytes([1u8; 32]));
        let msg = format!("{err}");
        assert!(msg.contains("Device not found"));
    }
}
