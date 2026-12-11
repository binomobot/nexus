//! NEXUS local network device discovery (mDNS/DNS-SD).
//!
//! Two backends are available:
//! - `MdnsDiscovery` — real mDNS/DNS-SD via the `mdns-sd` crate (production, Windows/Linux/macOS)
//! - `UdpDiscovery` — UDP beacon prototype (test/fallback, works on Android)
//!
//! Both implement the `Discovery` trait. The `DiscoveryService` wraps a backend
//! and provides the public API used by the rest of NEXUS.

use nexus_core::{DeviceId, NexusError, NexusResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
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
    announcements: Mutex<HashMap<DeviceId, DeviceAnnouncement>>,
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
            announcements: Mutex::new(HashMap::new()),
        })
    }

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

/// mDNS/DNS-SD discovery backend using the `mdns-sd` crate.
///
/// Advertises the local device as `_nexus._tcp.local` and browses for peers
/// advertising the same service type. Production backend for Windows/Linux/macOS.
pub struct MdnsDiscovery {
    device_id: DeviceId,
    device_name: String,
    port: u16,
    announcements: Arc<Mutex<HashMap<DeviceId, DeviceAnnouncement>>>,
    daemon: Mutex<Option<mdns_sd::ServiceDaemon>>,
    event_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for MdnsDiscovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MdnsDiscovery").finish_non_exhaustive()
    }
}

impl MdnsDiscovery {
    /// Create a new mDNS discovery backend.
    pub fn new(device_id: DeviceId, device_name: String, port: u16) -> NexusResult<Self> {
        Ok(Self {
            device_id,
            device_name,
            port,
            announcements: Arc::new(Mutex::new(HashMap::new())),
            daemon: Mutex::new(None),
            event_thread: Mutex::new(None),
        })
    }

    /// Return a clone of the announcements map (for testing/inspection).
    pub fn announcements_snapshot(&self) -> HashMap<DeviceId, DeviceAnnouncement> {
        self.announcements.lock().unwrap().clone()
    }
}

impl Discovery for MdnsDiscovery {
    fn start(&self) -> NexusResult<()> {
        // Create the mDNS daemon (spawns a background thread internally).
        let mdns = mdns_sd::ServiceDaemon::new()
            .map_err(|e| NexusError::Transport(format!("mDNS daemon failed: {e}")))?;

        // Browse for NEXUS services on the local network.
        let browse_rx = mdns
            .browse(NEXUS_MDNS_SERVICE)
            .map_err(|e| NexusError::Transport(format!("mDNS browse failed: {e}")))?;

        // Register our own service so peers can discover us.
        // The instance name is the device's short display ID for uniqueness.
        let instance_name = format!("nexus-{}", self.device_id.short_display());
        let host_name = format!("{}.local.", self.device_name);
        // Use the first non-loopback IPv4 address if available; fall back to 0.0.0.0
        // (mdns-sd will auto-fill the actual interface address on advertise).
        let listen_ip = "0.0.0.0";
        let short_id = self.device_id.short_display();
        let properties: &[(&str, &str)] = &[("device_id", short_id.as_str())];

        let service_info = mdns_sd::ServiceInfo::new(
            NEXUS_MDNS_SERVICE,
            &instance_name,
            &host_name,
            listen_ip,
            self.port,
            properties,
        )
        .map_err(|e| NexusError::Transport(format!("mDNS service info failed: {e}")))?;

        mdns.register(service_info)
            .map_err(|e| NexusError::Transport(format!("mDNS register failed: {e}")))?;
        // Optional: monitor daemon events (errors, name changes).
        let _monitor_rx = mdns.monitor().map_err(|e| {
            NexusError::Transport(format!("mDNS monitor failed: {e}"))
        })?;

        // Store the daemon for shutdown.
        {
            let mut daemon_guard = self.daemon.lock().unwrap();
            *daemon_guard = Some(mdns);
        }

        // Spawn a thread to receive browse events and populate announcements.
        let announcements = Arc::clone(&self.announcements);
        let thread = std::thread::spawn(move || {
            while let Ok(event) = browse_rx.recv() {
                match event {
                    mdns_sd::ServiceEvent::ServiceResolved(resolved) => {
                        if !resolved.is_valid() {
                            continue;
                        }
                        // Extract device_id from TXT properties if present.
                        let device_id_from_txt = resolved
                            .txt_properties
                            .get("device_id")
                            .map(|v| v.val_str())
                            .and_then(|s| {
                                let bytes: Vec<u8> = s
                                    .as_bytes()
                                    .chunks(2)
                                    .filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap_or("00"), 16).ok())
                                    .collect();
                                if bytes.len() == 32 {
                                    Some(DeviceId::from_bytes(bytes.try_into().unwrap()))
                                } else {
                                    None
                                }
                            });
                        // Fall back to deriving DeviceId from the fullname if no TXT property.
                        let device_id = device_id_from_txt.unwrap_or_else(|| {
                            // Hash the fullname to derive a stable DeviceId.
                            use sha2::{Digest, Sha256};
                            let mut hasher = Sha256::new();
                            hasher.update(resolved.fullname.as_bytes());
                            let result = hasher.finalize();
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&result);
                            DeviceId::from_bytes(arr)
                        });

                        // Use the first IP address as the contact address.
                        let address = resolved
                            .addresses
                            .iter()
                            .find_map(|addr| match addr {
                                mdns_sd::ScopedIp::V4(v4) => Some(v4.addr().to_string()),
                                mdns_sd::ScopedIp::V6(v6) => Some(v6.addr().to_string()),
                                _ => None,
                            })
                            .unwrap_or_else(|| "0.0.0.0".to_string());

                        let announcement = DeviceAnnouncement {
                            id: device_id,
                            name: resolved.fullname.clone(),
                            address,
                        };
                        announcements
                            .lock()
                            .unwrap()
                            .insert(device_id, announcement);
                    }
                    mdns_sd::ServiceEvent::ServiceRemoved(_, fullname) => {
                        // Remove the announcement when a service goes away.
                        if let Ok(mut ann) = announcements.lock() {
                            ann.retain(|_, v| v.name != fullname);
                        }
                    }
                    _ => {}
                }
            }
        });

        {
            let mut thread_guard = self.event_thread.lock().unwrap();
            *thread_guard = Some(thread);
        }

        Ok(())
    }

    fn stop(&self) -> NexusResult<()> {
        // Shutdown the mDNS daemon.
        if let Some(daemon) = self.daemon.lock().unwrap().take() {
            daemon.shutdown().map_err(|e| {
                NexusError::Transport(format!("mDNS shutdown failed: {e}"))
            })?;
        }
        // Wait for the event thread to finish.
        if let Some(thread) = self.event_thread.lock().unwrap().take() {
            let _ = thread.join();
        }
        // Clear announcements.
        self.announcements.lock().unwrap().clear();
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

/// High-level discovery service that wraps a backend.
///
/// Callers use this instead of the backend directly. It provides a stable
/// API regardless of whether mDNS or UDP beaconing is active.
pub struct DiscoveryService {
    backend: Box<dyn Discovery>,
}

impl std::fmt::Debug for DiscoveryService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryService").finish_non_exhaustive()
    }
}

impl DiscoveryService {
    /// Create a new DiscoveryService with the mDNS backend.
    pub fn new_mdns(device_id: DeviceId, device_name: String, port: u16) -> NexusResult<Self> {
        let backend = MdnsDiscovery::new(device_id, device_name, port)?;
        Ok(Self {
            backend: Box::new(backend),
        })
    }

    /// Create a new DiscoveryService with the UDP beacon backend (test/fallback).
    pub fn new_udp(device_id: DeviceId, device_name: String, port: u16) -> NexusResult<Self> {
        let backend = UdpDiscovery::new(device_id, device_name, port)?;
        Ok(Self {
            backend: Box::new(backend),
        })
    }

    /// Start discovery (browsing + advertising).
    pub fn start(&self) -> NexusResult<()> {
        self.backend.start()
    }

    /// Stop discovery.
    pub fn stop(&self) -> NexusResult<()> {
        self.backend.stop()
    }

    /// List all discovered device announcements.
    pub fn announcements(&self) -> Vec<DeviceAnnouncement> {
        self.backend.announcements()
    }
}

/// mDNS service type advertised by NEXUS devices.
pub const NEXUS_MDNS_SERVICE: &str = "_nexus._tcp.local";

/// Discovery beacon serialized over UDP (prototype fallback).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryBeacon {
    pub device_id: DeviceId,
    pub device_name: String,
    pub protocol_version: u16,
}

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("NEXUS error: {0}")]
    Nexus(#[from] NexusError),
    #[error("mDNS unavailable on this platform")]
    MdnsUnavailable,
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

    #[test]
    fn discovery_service_udp_backend() {
        let device_id = DeviceId::from_bytes([91u8; 32]);
        let service = DiscoveryService::new_udp(device_id, "Test Service".into(), 7331).unwrap();
        assert!(service.start().is_ok());
        assert!(service.stop().is_ok());
        assert!(service.announcements().is_empty());
    }

    #[test]
    fn discovery_service_mdns_backend() {
        let device_id = DeviceId::from_bytes([92u8; 32]);
        let service = DiscoveryService::new_mdns(device_id, "Test MDNS".into(), 7331).unwrap();
        // On Android dev host, multicast may be restricted; start() may return Err.
        // On Windows (MVP target), start() should succeed.
        let start_result = service.start();
        if start_result.is_ok() {
            assert!(service.stop().is_ok());
        }
        // Announcements should be empty regardless (no peers on test network)
        assert!(service.announcements().is_empty());
    }

    #[test]
    fn nexus_mdns_service_type() {
        assert_eq!(NEXUS_MDNS_SERVICE, "_nexus._tcp.local");
    }
}
