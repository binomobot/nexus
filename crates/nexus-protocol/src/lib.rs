//! NEXUS versioned protocol messages and length-prefixed framing.
//!
//! All messages carry a protocol version so peers can detect and reject
//! mismatched versions before any application data is processed.

use nexus_core::{DeviceId, NexusError, NexusResult, ProtocolVersion};
use serde::{Deserialize, Serialize};

/// Current protocol version.
pub const PROTOCOL_VERSION: u16 = ProtocolVersion::CURRENT.0;

/// Maximum size of a single framed message (protects against framing abuse).
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024; // 16 MB

/// All NEXUS protocol message types.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProtocolMessage {
    /// Discovery beacon: advertise presence on the LAN.
    DiscoveryBeacon(DiscoveryBeacon),
    /// Pairing request (initiator -> responder).
    PairingRequest(PairingRequest),
    /// Pairing response (responder -> initiator).
    PairingResponse(PairingResponse),
    /// Pairing confirmation from either side.
    PairingConfirm(PairingConfirm),
    /// Pairing rejection.
    PairingReject(PairingReject),
    /// Transfer request: sender asks to send file(s).
    TransferRequest(TransferRequest),
    /// Transfer acceptance: receiver approves.
    TransferAccept(TransferAccept),
    /// Transfer rejection: receiver declines.
    TransferReject(TransferReject),
    /// Data chunk of a file transfer.
    TransferChunk(TransferChunk),
    /// Chunk acknowledgement.
    TransferChunkAck(TransferChunkAck),
    /// Transfer complete (final hash verification result).
    TransferComplete(TransferComplete),
    /// Cancel an in-flight transfer or pairing.
    Cancel(Cancel),
    /// Generic error.
    Error(ErrorMessage),
}

/// Discovery beacon advertised by a device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryBeacon {
    pub device_id: DeviceId,
    pub device_name: String,
    pub os: String,
    pub capabilities: String, // JSON-serialized capabilities bitmask
    pub address: String,
    pub protocol_version: u16,
    pub timestamp_ms: u64,
}

/// Pairing request from initiator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingRequest {
    pub protocol_version: u16,
    pub initiator_device_id: DeviceId,
    pub initiator_ephemeral_public: [u8; 32],
    pub nonce: [u8; 32],
    pub pairing_method: String, // "qr" or "shortcode"
}

/// Pairing response from responder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingResponse {
    pub protocol_version: u16,
    pub responder_device_id: DeviceId,
    pub responder_ephemeral_public: [u8; 32],
    pub nonce: [u8; 32],
}

/// Pairing confirmation after SAS match.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingConfirm {
    pub device_id: DeviceId,
    pub sas: String, // 6-digit code both users compared
}

/// Pairing rejection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingReject {
    pub device_id: DeviceId,
    pub reason: String,
}

/// Transfer request: sender -> receiver.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferRequest {
    pub transfer_id: u64,
    pub sender_device_id: DeviceId,
    pub file_name: String,
    pub file_size: u64,
    pub file_hash: [u8; 32], // SHA-256 of the complete file
    pub chunk_count: u32,
    pub protocol_version: u16,
}

/// Transfer acceptance: receiver -> sender.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferAccept {
    pub transfer_id: u64,
    pub receiver_device_id: DeviceId,
    pub resume_offset: u64, // 0 for new transfer
}

/// Transfer rejection: receiver -> sender.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferReject {
    pub transfer_id: u64,
    pub receiver_device_id: DeviceId,
    pub reason: String,
}

/// A data chunk of a file transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferChunk {
    pub transfer_id: u64,
    pub chunk_index: u32,
    pub offset: u64,
    pub data: Vec<u8>,
    pub chunk_hash: [u8; 32], // SHA-256 of this chunk's data
}

/// Chunk acknowledgement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferChunkAck {
    pub transfer_id: u64,
    pub chunk_index: u32,
    pub next_offset: u64,
}

/// Transfer complete.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferComplete {
    pub transfer_id: u64,
    pub device_id: DeviceId,
    pub success: bool,
    pub final_hash: [u8; 32],
}

/// Cancel an in-flight operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cancel {
    pub transfer_id: Option<u64>,
    pub reason: String,
}

/// Generic error message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorMessage {
    pub code: u16,
    pub message: String,
}

/// Envelope wrapping a ProtocolMessage with version and length for framing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageEnvelope {
    pub version: u16,
    pub message: ProtocolMessage,
}

/// Serialize a ProtocolMessage into a length-prefixed byte frame.
pub fn frame_message(message: &ProtocolMessage) -> NexusResult<Vec<u8>> {
    let envelope = MessageEnvelope {
        version: PROTOCOL_VERSION,
        message: message.clone(),
    };
    let payload =
        serde_json::to_vec(&envelope).map_err(|e| NexusError::Serialization(e.to_string()))?;
    if payload.len() > MAX_FRAME_SIZE {
        return Err(NexusError::Transport(format!(
            "frame too large: {} > {}",
            payload.len(),
            MAX_FRAME_SIZE
        )));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Parse a length-prefixed frame from a buffer. Returns the message and the
/// number of bytes consumed, or None if the buffer is incomplete.
pub fn parse_frame(buf: &[u8]) -> NexusResult<Option<(ProtocolMessage, usize)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(NexusError::Transport(format!(
            "declared frame too large: {} > {}",
            len, MAX_FRAME_SIZE
        )));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let payload = &buf[4..4 + len];
    let envelope: MessageEnvelope =
        serde_json::from_slice(payload).map_err(|e| NexusError::Serialization(e.to_string()))?;
    if envelope.version != PROTOCOL_VERSION {
        return Err(NexusError::InvalidProtocolVersion {
            expected: PROTOCOL_VERSION,
            got: envelope.version,
        });
    }
    Ok(Some((envelope.message, 4 + len)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core::DeviceId;

    #[test]
    fn frame_and_parse_round_trip() {
        let msg = ProtocolMessage::DiscoveryBeacon(DiscoveryBeacon {
            device_id: DeviceId::from_bytes([7u8; 32]),
            device_name: "Test Device".into(),
            os: "Windows".into(),
            capabilities: "{}".into(),
            address: "192.168.1.10:7331".into(),
            protocol_version: PROTOCOL_VERSION,
            timestamp_ms: 1234567890,
        });

        let frame = frame_message(&msg).unwrap();
        assert!(frame.len() > 4);
        let (parsed, consumed) = parse_frame(&frame).unwrap().unwrap();
        assert_eq!(consumed, frame.len());
        match parsed {
            ProtocolMessage::DiscoveryBeacon(b) => {
                assert_eq!(b.device_name, "Test Device");
                assert_eq!(b.protocol_version, PROTOCOL_VERSION);
            }
            _ => panic!("wrong message type"),
        }
    }

    #[test]
    fn parse_frame_incomplete_returns_none() {
        let msg = ProtocolMessage::Cancel(Cancel {
            transfer_id: None,
            reason: "test".into(),
        });
        let frame = frame_message(&msg).unwrap();
        // Only give half the frame
        let partial = &frame[..frame.len() / 2];
        assert!(parse_frame(partial).unwrap().is_none());
    }

    #[test]
    fn parse_frame_wrong_version_errors() {
        // Build a frame manually with a wrong protocol version in the envelope.
        let envelope = MessageEnvelope {
            version: 999,
            message: ProtocolMessage::Cancel(Cancel {
                transfer_id: None,
                reason: "x".into(),
            }),
        };
        let payload = serde_json::to_vec(&envelope).unwrap();
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);

        let result = parse_frame(&frame);
        assert!(result.is_err());
        match result.unwrap_err() {
            NexusError::InvalidProtocolVersion { expected, got } => {
                assert_eq!(expected, PROTOCOL_VERSION);
                assert_eq!(got, 999);
            }
            _ => panic!("expected InvalidProtocolVersion"),
        }
    }

    #[test]
    fn frame_size_limit_enforced() {
        // A message with a huge data field should exceed MAX_FRAME_SIZE
        let big_data = vec![0u8; MAX_FRAME_SIZE + 1];
        let msg = ProtocolMessage::TransferChunk(TransferChunk {
            transfer_id: 0,
            chunk_index: 0,
            offset: 0,
            data: big_data,
            chunk_hash: [0u8; 32],
        });
        let result = frame_message(&msg);
        assert!(result.is_err());
    }

    #[test]
    fn parse_frame_empty_buffer_returns_none() {
        assert!(parse_frame(&[]).unwrap().is_none());
        assert!(parse_frame(&[0, 0, 0]).unwrap().is_none());
    }

    #[test]
    fn protocol_version_constant() {
        assert_eq!(PROTOCOL_VERSION, 1);
    }

    #[test]
    fn transfer_request_serialization() {
        let req = TransferRequest {
            transfer_id: 42,
            sender_device_id: DeviceId::from_bytes([9u8; 32]),
            file_name: "document.pdf".into(),
            file_size: 1024,
            file_hash: [0xab; 32],
            chunk_count: 4,
            protocol_version: PROTOCOL_VERSION,
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: TransferRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.transfer_id, 42);
        assert_eq!(parsed.file_name, "document.pdf");
        assert_eq!(parsed.file_size, 1024);
        assert_eq!(parsed.chunk_count, 4);
    }
}
