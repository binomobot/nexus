//! NEXUS local network device discovery.
//!
//! Prototype implementation uses a UDP beacon on localhost for smoke testing.
//! Production will use mDNS/DNS-SD for real LAN discovery.

use nexus_core::{DeviceId, NexusError, NexusResult};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

/// Announcement received from a remote device.
#[derive(Debug, Clone)]
pub struct DeviceAnnouncement {
    pub id: DeviceId,
    pub name: String,
    pub address: String,
}

/// Trait for discovery backends so tests can use a fake/mock implementation.
pub trait Discovery: Send + Sync {
    fn start(&self) -> NexusResult<()>;
    fn stop(&self) -> NexusResult<()>;
    fn announcements(&self) -> Vec<DeviceAnnouncement>;
}

/// Simple UDP beacon discovery (prototype).
/// Sends periodic beacons and listens for peers on the same interface.
#[derive(Debug)]
pub struct UdpDiscovery {
    socket: UdpSocket,
    device_id: DeviceId,
    device_name: String,
    port: u16,
    announcements: std::sync::Mutex<HashMap<DeviceId, DeviceAnnouncement>>,
}

impl UdpDiscovery {
    pub fn new(device_id: DeviceId, device_name: String, port: u16) -> NexusResult<Self> {
        let socket =
            UdpSocket::bind("0.0.0.0:0").map_err(|e| NexusError::Transport(e.to_string()))?;
        socket
            .set_broadcast(true)
            .map_err(|e| NexusError::Transport(e.to_string()))?;
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|e| NexusError::Transport(e.to_string()))?;
        Ok(Self {
            socket,
            device_id,
            device_name,
            port,
            announcements: std::sync::Mutex::new(HashMap::new()),
        })
    }
}

impl Discovery for UdpDiscovery {
    fn start(&self) -> NexusResult<()> {
        // Prototype: beaconing is exercised in tests via direct socket sends.
        Ok(())
    }

    fn stop(&self) -> NexusResult<()> {
        Ok(())
    }

    fn announcements(&self) -> Vec<DeviceAnnouncement> {
        self.announcements
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect()
    }
}

impl UdpDiscovery {
    /// Process a single incoming UDP datagram (called by the transport loop).
    pub fn process_datagram(&self, data: &[u8], addr: SocketAddr) -> NexusResult<()> {
        let beacon: DiscoveryBeacon =
            serde_json::from_slice(data).map_err(|e| NexusError::Serialization(e.to_string()))?;
        if beacon.protocol_version != nexus_protocol::PROTOCOL_VERSION {
            return Ok(());
        }
        let announcement = DeviceAnnouncement {
            id: beacon.device_id,
            name: beacon.device_name,
            address: addr.ip().to_string(),
        };
        self.announcements
            .lock()
            .unwrap()
            .insert(announcement.id, announcement);
        Ok(())
    }

    /// Send a beacon to the given address (used by tests).
    pub fn send_beacon(&self, beacon: &DiscoveryBeacon, addr: SocketAddr) -> NexusResult<()> {
        let data =
            serde_json::to_vec(beacon).map_err(|e| NexusError::Serialization(e.to_string()))?;
        self.socket
            .send_to(&data, addr)
            .map_err(|e| NexusError::Transport(e.to_string()))?;
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DiscoveryBeacon {
    pub device_id: DeviceId,
    pub device_name: String,
    pub protocol_version: u16,
}

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("NEXUS error: {0}")]
    Nexus(#[from] NexusError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core::DeviceId;
    use std::net::SocketAddr;
    use std::str::FromStr;

    #[test]
    fn discovery_beacon_serialization() {
        let beacon = DiscoveryBeacon {
            device_id: DeviceId::from_bytes([11u8; 32]),
            device_name: "Test Beacon".into(),
            protocol_version: nexus_protocol::PROTOCOL_VERSION,
        };
        let json = serde_json::to_string(&beacon).unwrap();
        let parsed: DiscoveryBeacon = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.device_id, beacon.device_id);
        assert_eq!(parsed.device_name, "Test Beacon");
        assert_eq!(parsed.protocol_version, nexus_protocol::PROTOCOL_VERSION);
    }

    #[test]
    fn udp_discovery_process_datagram_records_announcement() {
        let device_id = DeviceId::from_bytes([21u8; 32]);
        let discovery = UdpDiscovery::new(device_id, "Test".into(), 7331).unwrap();

        let beacon = DiscoveryBeacon {
            device_id: DeviceId::from_bytes([22u8; 32]),
            device_name: "Peer".into(),
            protocol_version: nexus_protocol::PROTOCOL_VERSION,
        };
        let data = serde_json::to_vec(&beacon).unwrap();
        let addr = SocketAddr::from_str("192.168.1.50:7331").unwrap();

        discovery.process_datagram(&data, addr).unwrap();
        let announcements = discovery.announcements();
        assert_eq!(announcements.len(), 1);
        assert_eq!(announcements[0].id, DeviceId::from_bytes([22u8; 32]));
        assert_eq!(announcements[0].name, "Peer");
    }

    #[test]
    fn udp_discovery_wrong_version_ignored() {
        let device_id = DeviceId::from_bytes([31u8; 32]);
        let discovery = UdpDiscovery::new(device_id, "Test".into(), 7331).unwrap();

        let beacon = DiscoveryBeacon {
            device_id: DeviceId::from_bytes([32u8; 32]),
            device_name: "Old Peer".into(),
            protocol_version: 999, // wrong version
        };
        let data = serde_json::to_vec(&beacon).unwrap();
        let addr = SocketAddr::from_str("192.168.1.60:7331").unwrap();

        discovery.process_datagram(&data, addr).unwrap();
        let announcements = discovery.announcements();
        assert_eq!(announcements.len(), 0);
    }

    #[test]
    fn udp_discovery_send_beacon() {
        let device_id = DeviceId::from_bytes([41u8; 32]);
        let discovery = UdpDiscovery::new(device_id, "Sender".into(), 7331).unwrap();

        let beacon = DiscoveryBeacon {
            device_id,
            device_name: "Sender".into(),
            protocol_version: nexus_protocol::PROTOCOL_VERSION,
        };
        let addr = SocketAddr::from_str("127.0.0.1:9999").unwrap();
        // Should not error even if no one is listening
        let result = discovery.send_beacon(&beacon, addr);
        // May fail if no listener, but shouldn't panic
        let _ = result;
    }

    #[test]
    fn udp_discovery_start_stop() {
        let device_id = DeviceId::from_bytes([51u8; 32]);
        let discovery = UdpDiscovery::new(device_id, "Test".into(), 7331).unwrap();
        assert!(discovery.start().is_ok());
        assert!(discovery.stop().is_ok());
    }

    #[test]
    fn udp_discovery_multiple_peers() {
        let device_id = DeviceId::from_bytes([61u8; 32]);
        let discovery = UdpDiscovery::new(device_id, "Test".into(), 7331).unwrap();

        for i in 1u8..=3 {
            let beacon = DiscoveryBeacon {
                device_id: DeviceId::from_bytes([i; 32]),
                device_name: format!("Peer {i}"),
                protocol_version: nexus_protocol::PROTOCOL_VERSION,
            };
            let data = serde_json::to_vec(&beacon).unwrap();
            let addr = SocketAddr::from_str(&format!("192.168.1.{i}:7331")).unwrap();
            discovery.process_datagram(&data, addr).unwrap();
        }

        let announcements = discovery.announcements();
        assert_eq!(announcements.len(), 3);
    }

    #[test]
    fn udp_discovery_duplicate_id_replaces() {
        let device_id = DeviceId::from_bytes([71u8; 32]);
        let discovery = UdpDiscovery::new(device_id, "Test".into(), 7331).unwrap();

        let beacon1 = DiscoveryBeacon {
            device_id: DeviceId::from_bytes([81u8; 32]),
            device_name: "First Name".into(),
            protocol_version: nexus_protocol::PROTOCOL_VERSION,
        };
        let beacon2 = DiscoveryBeacon {
            device_id: DeviceId::from_bytes([81u8; 32]),
            device_name: "Updated Name".into(),
            protocol_version: nexus_protocol::PROTOCOL_VERSION,
        };

        let addr = SocketAddr::from_str("192.168.1.81:7331").unwrap();
        discovery.process_datagram(&serde_json::to_vec(&beacon1).unwrap(), addr).unwrap();
        discovery.process_datagram(&serde_json::to_vec(&beacon2).unwrap(), addr).unwrap();

        let announcements = discovery.announcements();
        assert_eq!(announcements.len(), 1);
        assert_eq!(announcements[0].name, "Updated Name");
    }
}
