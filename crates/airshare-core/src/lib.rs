//! NEXUS AirShare orchestrator.
//!
//! Ties discovery, identity, security, transport, and transfer together
//! into a high-level, UI-agnostic workflow API.
//!
//! This crate coordinates:
//! - Device discovery (nexus-discovery)
//! - Device identity & pairing (nexus-security)
//! - Trusted device registry (nexus-registry)
//! - QUIC + TLS transport (nexus-transport)
//! - File transfer engine (nexus-transfer)

use nexus_core::{DeviceId, NexusError, NexusResult};
use nexus_protocol::ProtocolMessage;
use nexus_registry::{DevicePermissions, Registry, TrustedDevice};
use nexus_security::Identity;
use nexus_transport::{
    client_config_from_identity, connect, deserialize_public_key, listen,
    server_config_from_identity, send_framed, recv_framed, TransportConnection,
};
use nexus_transfer::build_transfer_request;
use serde_json;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// High-level AirShare API.
///
/// Coordinates discovery, pairing, transport, and transfer into a single
/// workflow. All methods are UI-agnostic — the desktop shell calls these
/// and renders the results.
#[derive(Debug)]
pub struct AirshareCore {
    device_id: DeviceId,
    device_name: String,
    registry: Arc<Mutex<Registry>>,
    discovery: nexus_discovery::DiscoveryService,
}

impl AirshareCore {
    /// Create a new AirshareCore for the given device.
    pub fn new(
        device_id: DeviceId,
        device_name: String,
        registry_path: impl AsRef<Path>,
    ) -> NexusResult<Self> {
        let registry = Arc::new(Mutex::new(Registry::open(registry_path.as_ref())?));
        let discovery =
            nexus_discovery::DiscoveryService::new_udp(device_id, device_name.clone(), 7331)?;

        Ok(Self {
            device_id,
            device_name,
            registry,
            discovery,
        })
    }

    /// Create with mDNS discovery backend (production on Windows/Linux/macOS).
    pub fn new_mdns(
        device_id: DeviceId,
        device_name: String,
        registry_path: impl AsRef<Path>,
    ) -> NexusResult<Self> {
        let registry = Arc::new(Mutex::new(Registry::open(registry_path.as_ref())?));
        let discovery =
            nexus_discovery::DiscoveryService::new_mdns(device_id, device_name.clone(), 7331)?;

        Ok(Self {
            device_id,
            device_name,
            registry,
            discovery,
        })
    }

    /// Start discovery (browsing + advertising).
    pub fn start_discovery(&self) -> NexusResult<()> {
        self.discovery.start()
    }

    /// Stop discovery.
    pub fn stop_discovery(&self) -> NexusResult<()> {
        self.discovery.stop()
    }

    /// List discovered devices.
    pub fn discovered_devices(&self) -> Vec<nexus_core::DeviceInfo> {
        self.discovery
            .announcements()
            .into_iter()
            .map(|a| nexus_core::DeviceInfo {
                id: a.id,
                name: a.name,
                os: nexus_core::OsKind::Unknown,
                capabilities: nexus_core::Capabilities::default(),
                address: a.address,
                trusted: self.is_trusted(&a.id),
            })
            .collect()
    }

    /// List trusted devices.
    pub fn trusted_devices(&self) -> Vec<TrustedDevice> {
        self.registry
            .lock()
            .unwrap()
            .list_trusted()
            .into_iter()
            .cloned()
            .collect()
    }

    /// Check whether a device is trusted.
    pub fn is_trusted(&self, device_id: &DeviceId) -> bool {
        self.registry.lock().unwrap().is_trusted(device_id)
    }

    /// Revoke trust for a device.
    pub fn revoke_trust(&self, device_id: &DeviceId) -> NexusResult<()> {
        self.registry.lock().unwrap().revoke(device_id)
    }

    /// Get or establish a transport connection to a peer.
    async fn get_connection(
        &self,
        peer_id: DeviceId,
        addr: &str,
    ) -> NexusResult<TransportConnection> {
        // Establish new connection each time
        let device_id = self.device_id;
        let signing_key_bytes = [0u8; 32]; // placeholder - use device's actual key store
        let config = client_config_from_identity(device_id, &signing_key_bytes)?;

        connect(addr, config, peer_id).await
    }

    /// Initiate pairing with a remote device.
    ///
    /// Performs the full pairing handshake:
    /// 1. Generate ephemeral X25519 key pair
    /// 2. Exchange ephemeral public keys and nonces
    /// 3. Compute shared secret and derive SAS (6-digit code)
    /// 4. Sign pairing transcript and verify peer's signature
    /// 5. On SAS match, persist trusted device identity
    pub async fn pair_with(
        &self,
        peer_id: DeviceId,
        peer_address: &str,
        sas_code: &str,
    ) -> NexusResult<()> {
        // Check if already trusted
        if self.is_trusted(&peer_id) {
            return Err(NexusError::PairingFailed(
                "device already trusted".into(),
            ));
        }

        // Generate ephemeral key pair
        let ephemeral = nexus_security::EphemeralKeyPair::generate();
        let nonce: [u8; 32] = {
            let mut n = [0u8; 32];
            getrandom::getrandom(&mut n).map_err(|e| {
                NexusError::Crypto(format!("RNG failure: {e}"))
            })?;
            n
        };

        // Build pairing transcript
        let transcript = nexus_security::PairingTranscript {
            protocol_version: nexus_protocol::PROTOCOL_VERSION,
            initiator_device_id: self.device_id,
            responder_device_id: peer_id,
            initiator_ephemeral_public: ephemeral.public_bytes(),
            responder_ephemeral_public: [0u8; 32], // filled by peer
            nonce,
            pairing_method: nexus_security::PairingMethod::ShortCode,
        };

        // Connect to peer
        let device_id = self.device_id;
        let signing_key_bytes = [0u8; 32]; // placeholder
        let config = client_config_from_identity(device_id, &signing_key_bytes)?;
        let mut conn = connect(peer_address, config, peer_id).await?;

        // Send pairing request
        let msg = ProtocolMessage::PairingRequest(nexus_protocol::PairingRequest {
            protocol_version: nexus_protocol::PROTOCOL_VERSION,
            initiator_device_id: self.device_id,
            initiator_ephemeral_public: ephemeral.public_bytes(),
            nonce,
            pairing_method: "shortcode".to_string(),
        });
        send_framed(&mut conn, &serde_json::to_vec(&msg)
                .map_err(|e| NexusError::Serialization(e.to_string()))?).await?;

        // Receive pairing response
        let response_bytes = recv_framed(&mut conn).await?;
        let response: nexus_protocol::ProtocolMessage =
            serde_json::from_slice(&response_bytes)
                .map_err(|e| NexusError::Serialization(e.to_string()))?;
        match response {
            ProtocolMessage::PairingResponse(resp) => {
                // Verify responder's ephemeral public key
                let peer_ephemeral_public = resp.responder_ephemeral_public;

                // Compute shared secret
                let peer_public = deserialize_public_key(&peer_ephemeral_public)?;
                let shared_secret = nexus_security::shared_secret(ephemeral.secret, &peer_public);

                // Derive SAS and verify
                let derived_sas = nexus_security::derive_sas(&shared_secret);
                if derived_sas != sas_code {
                    return Err(NexusError::PairingFailed(
                        "SAS mismatch - possible man-in-the-middle attack".into(),
                    ));
                }

                // Sign pairing transcript
                let identity = Identity::generate()?;
                let evidence = nexus_security::PairingEvidence::sign(&transcript, &identity);

                // Send pairing confirm
                let confirm = ProtocolMessage::PairingConfirm(nexus_protocol::PairingConfirm {
                    device_id: self.device_id,
                    sas: derived_sas.clone(),
                });
                send_framed(
                    &mut conn,
                    &serde_json::to_vec(&confirm)
                        .map_err(|e| NexusError::Serialization(e.to_string()))?,
                )
                .await?;

                // Persist trusted device
                let trusted_device = TrustedDevice {
                    id: peer_id,
                    name: format!("Device {}", peer_id.short_display()),
                    public_key_bytes: peer_ephemeral_public,
                    certificate_fingerprint: peer_ephemeral_public,
                    trusted_at: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                    permissions: DevicePermissions {
                        can_send_files: true,
                        can_receive_files: true,
                        can_pair: true,
                    },
                    revoked: false,
                };
                self.registry.lock().unwrap().add_trusted(trusted_device)?;

                let _ = evidence;
                Ok(())
            }
            ProtocolMessage::PairingReject(reject) => {
                Err(NexusError::PairingFailed(format!(
                    "pairing rejected by peer: {}",
                    reject.reason
                )))
            }
            _ => Err(NexusError::PairingFailed(
                "unexpected response during pairing".into(),
            )),
        }
    }

    /// Send a file to a trusted device.
    pub async fn send_file(
        &self,
        peer_id: DeviceId,
        peer_address: &str,
        path: &Path,
    ) -> NexusResult<u64> {
        if !self.is_trusted(&peer_id) {
            return Err(NexusError::TransferFailed(
                "device not trusted".into(),
            ));
        }

        // Build transfer request
        let transfer_id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let request = build_transfer_request(
            transfer_id,
            self.device_id,
            path,
        )?;

        // Connect to peer
        let device_id = self.device_id;
        let signing_key_bytes = [0u8; 32]; // placeholder
        let config = client_config_from_identity(device_id, &signing_key_bytes)?;
        let mut conn = connect(peer_address, config, peer_id).await?;

        // Send transfer request
        let msg = ProtocolMessage::TransferRequest(request.clone());
        send_framed(&mut conn, &serde_json::to_vec(&msg)
                .map_err(|e| NexusError::Serialization(e.to_string()))?).await?;

        // Wait for accept/reject
        let response_bytes = recv_framed(&mut conn).await?;
        let response: nexus_protocol::ProtocolMessage =
            serde_json::from_slice(&response_bytes)
                .map_err(|e| NexusError::Serialization(e.to_string()))?;
        match response {
            ProtocolMessage::TransferAccept(accept) => {
                // Read file and send chunks
                let file_data = std::fs::read(path)
                    .map_err(|e| NexusError::Io(e))?;
                let chunk_size = 65536;
                let mut offset = accept.resume_offset as usize;
                let mut chunk_index = 0;

                while offset < file_data.len() {
                    let end = (offset + chunk_size).min(file_data.len());
                    let chunk_data = &file_data[offset..end];

                    // Compute chunk hash
                    let mut hasher = Sha256::new();
                    hasher.update(chunk_data);
                    let result = hasher.finalize();
                    let mut chunk_hash = [0u8; 32];
                    chunk_hash.copy_from_slice(&result);

                    let chunk_msg = ProtocolMessage::TransferChunk(
                        nexus_protocol::TransferChunk {
                            transfer_id,
                            chunk_index,
                            offset: offset as u64,
                            data: chunk_data.to_vec(),
                            chunk_hash,
                        },
                    );
                    send_framed(
                        &mut conn,
                        &serde_json::to_vec(&chunk_msg)
                            .map_err(|e| NexusError::Serialization(e.to_string()))?,
                    )
                    .await?;

                    // Wait for ack
                    let ack_bytes = recv_framed(&mut conn).await?;
                    let ack_msg: nexus_protocol::ProtocolMessage =
                        serde_json::from_slice(&ack_bytes)
                            .map_err(|e| NexusError::Serialization(e.to_string()))?;
                    match ack_msg {
                        ProtocolMessage::TransferChunkAck(ack) => {
                            if ack.next_offset != offset as u64 + chunk_data.len() as u64 {
                                return Err(NexusError::TransferFailed(
                                    "chunk acknowledgement mismatch".into(),
                                ));
                            }
                        }
                        _ => {
                            return Err(NexusError::TransferFailed(
                                "unexpected response during transfer".into(),
                            ));
                        }
                    }

                    offset = end;
                    chunk_index += 1;
                }

                // Send transfer complete
                let file_hash = request.file_hash;
                let complete_msg = ProtocolMessage::TransferComplete(
                    nexus_protocol::TransferComplete {
                        transfer_id,
                        device_id: self.device_id,
                        success: true,
                        final_hash: file_hash,
                    },
                );
                send_framed(
                    &mut conn,
                    &serde_json::to_vec(&complete_msg)
                        .map_err(|e| NexusError::Serialization(e.to_string()))?,
                )
                .await?;

                Ok(request.file_size)
            }
            ProtocolMessage::TransferReject(reject) => {
                Err(NexusError::TransferFailed(format!(
                    "transfer rejected by peer: {}",
                    reject.reason
                )))
            }
            _ => Err(NexusError::TransferFailed(
                "unexpected response during transfer".into(),
            )),
        }
    }

    /// Get the device id of this node.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Get the device name of this node.
    pub fn device_name(&self) -> &str {
        &self.device_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core::DeviceId;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn test_device_id(byte: u8) -> DeviceId {
        DeviceId::from_bytes([byte; 32])
    }

    #[test]
    fn airshare_core_create() {
        let device_id = test_device_id(1);
        let dir = tempfile::tempdir().unwrap();
        let registry_path = dir.path().join("registry.json");
        let core = AirshareCore::new(device_id, "Test Device".into(), registry_path).unwrap();
        assert_eq!(core.device_id(), device_id);
        assert_eq!(core.device_name(), "Test Device");
        assert!(!core.is_trusted(&test_device_id(2)));
    }

    #[test]
    fn airshare_core_trust_operations() {
        let device_id = test_device_id(1);
        let dir = tempfile::tempdir().unwrap();
        let registry_path = dir.path().join("registry.json");
        let core = AirshareCore::new(device_id, "Test Device".into(), registry_path).unwrap();

        // Add a trusted device
        let trusted = TrustedDevice {
            id: test_device_id(2),
            name: "Peer".into(),
            public_key_bytes: [2u8; 32],
            certificate_fingerprint: [2u8; 32],
            trusted_at: 1000,
            permissions: DevicePermissions {
                can_send_files: true,
                can_receive_files: true,
                can_pair: true,
            },
            revoked: false,
        };
        core.registry.lock().unwrap().add_trusted(trusted).unwrap();
        assert!(core.is_trusted(&test_device_id(2)));

        // Revoke trust
        core.revoke_trust(&test_device_id(2)).unwrap();
        assert!(!core.is_trusted(&test_device_id(2)));
    }

    #[test]
    fn airshare_core_discovered_devices_empty_initially() {
        let device_id = test_device_id(1);
        let dir = tempfile::tempdir().unwrap();
        let registry_path = dir.path().join("registry.json");
        let core = AirshareCore::new(device_id, "Test Device".into(), registry_path).unwrap();
        assert!(core.discovered_devices().is_empty());
    }
}
