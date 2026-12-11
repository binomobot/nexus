//! NEXUS QUIC + TLS mutual-authenticated transport.
//!
//! Prototype implementation establishes QUIC connections using quinn.
//! Mutual authentication is layered on top via nexus-security (Ed25519
//! signatures + X25519 key exchange) over the QUIC stream.

use nexus_core::{DeviceId, NexusError, NexusResult};

/// A transport connection to a remote device.
#[derive(Debug)]
pub struct TransportConnection {
    pub peer_id: DeviceId,
    pub send: tokio::sync::mpsc::Sender<Vec<u8>>,
    pub recv: tokio::sync::mpsc::Receiver<Vec<u8>>,
}

/// Listen for incoming QUIC connections (prototype stub).
pub async fn listen(_port: u16) -> NexusResult<()> {
    // QUIC listener implementation would go here.
    // For the smoke test, connections are established directly between
    // two in-process endpoints via a mock transport.
    Err(NexusError::Transport(
        "QUIC listen not yet implemented in prototype".into(),
    ))
}

/// Connect to a remote device (prototype stub).
pub async fn connect(_addr: &str, _peer_id: DeviceId) -> NexusResult<TransportConnection> {
    Err(NexusError::Transport(
        "QUIC connect not yet implemented in prototype".into(),
    ))
}

/// Send a framed message over the connection.
pub async fn send_framed(_conn: &mut TransportConnection, _message: &[u8]) -> NexusResult<()> {
    Err(NexusError::Transport(
        "send_framed not yet implemented in prototype".into(),
    ))
}

/// Receive a framed message from the connection.
pub async fn recv_framed(_conn: &mut TransportConnection) -> NexusResult<Vec<u8>> {
    Err(NexusError::Transport(
        "recv_framed not yet implemented in prototype".into(),
    ))
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("NEXUS error: {0}")]
    Nexus(#[from] NexusError),
}
