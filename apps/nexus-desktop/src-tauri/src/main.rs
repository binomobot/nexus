#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use nexus_core::{DeviceId, NexusError, NexusResult};
use nexus_discovery::DiscoveryService;
use nexus_protocol::ProtocolMessage;
use nexus_registry::{DevicePermissions, Registry, TrustedDevice};
use nexus_security::{EphemeralKeyPair, Identity, PairingEvidence};
use nexus_transport::{
    client_config_from_identity, connect, deserialize_public_key, listen,
    server_config_from_identity, send_framed, recv_framed, TransportConnection,
};
use nexus_transfer::build_transfer_request;
use serde::{Deserialize, Serialize};
use serde_json;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Tauri command types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceInfoDto {
    pub id: String,
    pub name: String,
    pub os: String,
    pub address: String,
    pub trusted: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PairingRequestDto {
    pub peer_id: String,
    pub peer_address: String,
    pub sas_code: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SendFileDto {
    pub peer_id: String,
    pub peer_address: String,
    pub file_path: String,
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AppState {
    pub device_id: DeviceId,
    pub device_name: String,
    pub registry: Arc<Mutex<Registry>>,
    pub discovery: Mutex<Option<DiscoveryService>>,
}

impl AppState {
    pub fn new(
        device_id: DeviceId,
        device_name: String,
        registry_path: PathBuf,
    ) -> NexusResult<Self> {
        let registry = Arc::new(Mutex::new(Registry::open(&registry_path)?));
        let discovery = Mutex::new(None);
        Ok(Self {
            device_id,
            device_name,
            registry,
            discovery,
        })
    }
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------

#[tauri::command]
fn get_device_id(state: tauri::State<'_, AppState>) -> String {
    state.device_id.short_display()
}

#[tauri::command]
fn get_device_name(state: tauri::State<'_, AppState>) -> String {
    state.device_name.clone()
}

#[tauri::command]
fn start_discovery(state: tauri::State<'_, AppState>) -> Result<String, String> {
    let mut discovery_guard = state.discovery.lock().unwrap();
    if discovery_guard.is_some() {
        return Ok("already started".to_string());
    }

    let discovery = DiscoveryService::new_udp(
        state.device_id,
        state.device_name.clone(),
        7331,
    )
    .map_err(|e| e.to_string())?;

    discovery.start().map_err(|e| e.to_string())?;
    *discovery_guard = Some(discovery);
    Ok("started".to_string())
}

#[tauri::command]
fn stop_discovery(state: tauri::State<'_, AppState>) -> Result<String, String> {
    let mut discovery_guard = state.discovery.lock().unwrap();
    if let Some(discovery) = discovery_guard.take() {
        discovery.stop().map_err(|e| e.to_string())?;
    }
    Ok("stopped".to_string())
}

#[tauri::command]
fn get_discovered_devices(state: tauri::State<'_, AppState>) -> Vec<DeviceInfoDto> {
    state
        .discovery
        .lock()
        .unwrap()
        .as_ref()
        .map(|d| {
            d.announcements()
                .into_iter()
                .map(|a| DeviceInfoDto {
                    id: a.id.short_display(),
                    name: a.name,
                    os: "unknown".to_string(),
                    address: a.address,
                    trusted: state.registry.lock().unwrap().is_trusted(&a.id),
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tauri::command]
fn get_trusted_devices(state: tauri::State<'_, AppState>) -> Vec<DeviceInfoDto> {
    state
        .registry
        .lock()
        .unwrap()
        .list_trusted()
        .iter()
        .map(|d| DeviceInfoDto {
            id: d.id.short_display(),
            name: d.name.clone(),
            os: "unknown".to_string(),
            address: "".to_string(),
            trusted: true,
        })
        .collect()
}

#[tauri::command]
fn pair_with(
    state: tauri::State<'_, AppState>,
    dto: PairingRequestDto,
) -> Result<String, String> {
    let peer_id = DeviceId::from_hex(&dto.peer_id)
        .map_err(|e| e.to_string())?;

    if state.registry.lock().unwrap().is_trusted(&peer_id) {
        return Err("device already trusted".to_string());
    }

    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let signing_key_bytes = [0u8; 32]; // placeholder
        let config = client_config_from_identity(
            state.device_id,
            &signing_key_bytes,
        )
        .map_err(|e| e.to_string())?;

        let mut conn = connect(
            &dto.peer_address,
            config,
            peer_id,
        )
        .await
        .map_err(|e| e.to_string())?;

        let ephemeral = EphemeralKeyPair::generate();
        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| e.to_string())?;

        let transcript = nexus_security::PairingTranscript {
            protocol_version: nexus_protocol::PROTOCOL_VERSION,
            initiator_device_id: state.device_id,
            responder_device_id: peer_id,
            initiator_ephemeral_public: ephemeral.public_bytes(),
            responder_ephemeral_public: [0u8; 32],
            nonce,
            pairing_method: nexus_security::PairingMethod::ShortCode,
        };

        let msg = ProtocolMessage::PairingRequest(nexus_protocol::PairingRequest {
            protocol_version: nexus_protocol::PROTOCOL_VERSION,
            initiator_device_id: state.device_id,
            initiator_ephemeral_public: ephemeral.public_bytes(),
            nonce,
            pairing_method: "shortcode".to_string(),
        });
        send_framed(&mut conn, &serde_json::to_vec(&msg)
            .map_err(|e| e.to_string())?)
            .await
            .map_err(|e| e.to_string())?;

        let response_bytes = recv_framed(&mut conn).await
            .map_err(|e| e.to_string())?;
        let response: nexus_protocol::ProtocolMessage =
            serde_json::from_slice(&response_bytes)
                .map_err(|e| e.to_string())?;

        match response {
            ProtocolMessage::PairingResponse(resp) => {
                let peer_public = deserialize_public_key(&resp.responder_ephemeral_public)
                    .map_err(|e| e.to_string())?;
                let shared_secret = nexus_security::shared_secret(ephemeral.secret, &peer_public);
                let derived_sas = nexus_security::derive_sas(&shared_secret);

                if derived_sas != dto.sas_code {
                    return Err("SAS mismatch - possible man-in-the-middle attack".to_string());
                }

                let identity = Identity::generate()
                    .map_err(|e| e.to_string())?;
                let _evidence = PairingEvidence::sign(&transcript, &identity);

                let confirm = ProtocolMessage::PairingConfirm(nexus_protocol::PairingConfirm {
                    device_id: state.device_id,
                    sas: derived_sas.clone(),
                });
                send_framed(&mut conn, &serde_json::to_vec(&confirm)
                    .map_err(|e| e.to_string())?)
                    .await
                    .map_err(|e| e.to_string())?;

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
                state.registry.lock().unwrap().add_trusted(trusted_device)
                    .map_err(|e| e.to_string())?;

                Ok("paired".to_string())
            }
            ProtocolMessage::PairingReject(reject) => {
                Err(format!("pairing rejected by peer: {}", reject.reason))
            }
            _ => Err("unexpected response during pairing".to_string()),
        }
    })
}

#[tauri::command]
fn send_file(
    state: tauri::State<'_, AppState>,
    dto: SendFileDto,
) -> Result<u64, String> {
    if !state.registry.lock().unwrap().is_trusted(&dto.peer_id.parse().unwrap_or(DeviceId::from_bytes([0;32]))) {
        return Err("device not trusted".to_string());
    }

    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let signing_key_bytes = [0u8; 32];
        let config = client_config_from_identity(
            state.device_id,
            &signing_key_bytes,
        )
        .map_err(|e| e.to_string())?;

        let mut conn = connect(
            &dto.peer_address,
            config,
            dto.peer_id.parse().unwrap_or(DeviceId::from_bytes([0;32])),
        )
        .await
        .map_err(|e| e.to_string())?;

        let path = std::path::Path::new(&dto.file_path);
        let request = build_transfer_request(
            0, // transfer_id - use timestamp in production
            state.device_id,
            path,
        )
        .map_err(|e| e.to_string())?;

        let msg = ProtocolMessage::TransferRequest(request.clone());
        send_framed(&mut conn, &serde_json::to_vec(&msg)
            .map_err(|e| e.to_string())?)
            .await
            .map_err(|e| e.to_string())?;

        let response_bytes = recv_framed(&mut conn).await
            .map_err(|e| e.to_string())?;
        let response: nexus_protocol::ProtocolMessage =
            serde_json::from_slice(&response_bytes)
                .map_err(|e| e.to_string())?;

        match response {
            ProtocolMessage::TransferAccept(accept) => {
                let file_data = std::fs::read(path)
                    .map_err(|e| e.to_string())?;
                let chunk_size = 65536;
                let mut offset = accept.resume_offset as usize;
                let mut chunk_index = 0;

                while offset < file_data.len() {
                    let end = (offset + chunk_size).min(file_data.len());
                    let chunk_data = &file_data[offset..end];

                    let mut hasher = Sha256::new();
                    hasher.update(chunk_data);
                    let result = hasher.finalize();
                    let mut chunk_hash = [0u8; 32];
                    chunk_hash.copy_from_slice(&result);

                    let chunk_msg = ProtocolMessage::TransferChunk(
                        nexus_protocol::TransferChunk {
                            transfer_id: request.transfer_id,
                            chunk_index,
                            offset: offset as u64,
                            data: chunk_data.to_vec(),
                            chunk_hash,
                        },
                    );
                    send_framed(&mut conn, &serde_json::to_vec(&chunk_msg)
                        .map_err(|e| e.to_string())?)
                        .await
                        .map_err(|e| e.to_string())?;

                    let ack_bytes = recv_framed(&mut conn).await
                        .map_err(|e| e.to_string())?;
                    let ack_msg: nexus_protocol::ProtocolMessage =
                        serde_json::from_slice(&ack_bytes)
                            .map_err(|e| e.to_string())?;

                    match ack_msg {
                        ProtocolMessage::TransferChunkAck(ack) => {
                            if ack.next_offset != offset as u64 + chunk_data.len() as u64 {
                                return Err("chunk acknowledgement mismatch".to_string());
                            }
                        }
                        _ => {
                            return Err("unexpected response during transfer".to_string());
                        }
                    }

                    offset = end;
                    chunk_index += 1;
                }

                let complete_msg = ProtocolMessage::TransferComplete(
                    nexus_protocol::TransferComplete {
                        transfer_id: request.transfer_id,
                        device_id: state.device_id,
                        success: true,
                        final_hash: request.file_hash,
                    },
                );
                send_framed(&mut conn, &serde_json::to_vec(&complete_msg)
                    .map_err(|e| e.to_string())?)
                    .await
                    .map_err(|e| e.to_string())?;

                Ok(request.file_size)
            }
            ProtocolMessage::TransferReject(reject) => {
                Err(format!("transfer rejected by peer: {}", reject.reason))
            }
            _ => Err("unexpected response during transfer".to_string()),
        }
    })
}

fn main() {
    let device_id = DeviceId::generate();
    let device_name = format!("NEXUS-{}", device_id.short_display());
    let registry_path = PathBuf::from("nexus-registry.json");

    let state = AppState::new(device_id, device_name.clone(), registry_path)
        .expect("failed to initialize app state");

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            get_device_id,
            get_device_name,
            start_discovery,
            stop_discovery,
            get_discovered_devices,
            get_trusted_devices,
            pair_with,
            send_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running NEXUS application");
}
