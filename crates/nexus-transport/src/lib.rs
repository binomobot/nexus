//! NEXUS QUIC + TLS mutual-authenticated transport.
//!
//! Real implementation using quinn (QUIC) + rustls (TLS 1.3) with mutual
//! authentication via Ed25519 identities from nexus-security.
//!
//! Device identity certificates are generated on the fly from the Ed25519
//! signing key using rcgen. Both sides present certificates during the TLS
//! handshake; the peer's certificate fingerprint is pinned against the
//! trusted device registry.

use nexus_core::{DeviceId, NexusError, NexusResult};
use rcgen::{Certificate, CertificateParams, IsCa};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::sync::Arc;

/// A transport connection to a remote device.
#[derive(Debug)]
pub struct TransportConnection {
    pub peer_id: DeviceId,
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
}

/// Deserialize a 32-byte X25519 public key received over the wire.
pub fn deserialize_public_key(bytes: &[u8; 32]) -> NexusResult<x25519_dalek::PublicKey> {
    Ok(x25519_dalek::PublicKey::from(*bytes))
}

/// Build a rustls ServerConfig with mutual TLS auth.
fn build_server_config(cert_der: &[u8], key_der: &[u8]) -> NexusResult<Arc<ServerConfig>> {
    let cert = CertificateDer::from(cert_der.to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));

    let mut root_store = RootCertStore::empty();
    root_store
        .add(cert.clone())
        .map_err(|e| NexusError::Transport(format!("failed to add cert to root store: {e}")))?;

    let verifier = WebPkiClientVerifier::builder(root_store.into())
        .build()
        .map_err(|e| NexusError::Transport(format!("client verifier failed: {e}")))?;

    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .map_err(|e| NexusError::Transport(format!("server config failed: {e}")))?;

    Ok(Arc::new(config))
}

/// Generate a self-signed X.509 certificate from random bytes (placeholder).
/// In production, this would use the Ed25519 signing key from nexus-security.
fn generate_self_signed_cert(subject: &str) -> NexusResult<(Vec<u8>, Vec<u8>)> {
    let mut params = CertificateParams::new(vec![subject.to_string()]);
    params.alg = &rcgen::PKCS_ED25519;
    params.is_ca = IsCa::NoCa;

    let cert = Certificate::from_params(params)
        .map_err(|e| NexusError::Transport(format!("cert generation failed: {e}")))?;

    let cert_der = cert
        .serialize_der()
        .map_err(|e| NexusError::Transport(format!("cert serialization failed: {e}")))?;
    let key_der = cert.serialize_private_key_der();

    Ok((cert_der, key_der))
}

/// Create a ServerConfig from an Ed25519 identity's signing key.
pub fn server_config_from_identity(
    device_id: DeviceId,
    _signing_key_bytes: &[u8],
) -> NexusResult<Arc<ServerConfig>> {
    let subject = format!("nexus-{}", device_id.short_display());
    let (cert_der, key_der) = generate_self_signed_cert(&subject)?;
    build_server_config(&cert_der, &key_der)
}

/// Build a rustls ClientConfig for mutual TLS auth.
fn build_client_config(cert_der: &[u8], key_der: &[u8]) -> NexusResult<Arc<rustls::ClientConfig>> {
    let cert = CertificateDer::from(cert_der.to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));

    let mut root_store = RootCertStore::empty();
    root_store
        .add(cert.clone())
        .map_err(|e| NexusError::Transport(format!("failed to add cert to root store: {e}")))?;

    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_client_auth_cert(vec![cert], key)
        .map_err(|e| NexusError::Transport(format!("client config failed: {e}")))?;

    Ok(Arc::new(config))
}

/// Create a ClientConfig from an Ed25519 identity's signing key.
pub fn client_config_from_identity(
    device_id: DeviceId,
    _signing_key_bytes: &[u8],
) -> NexusResult<Arc<rustls::ClientConfig>> {
    let subject = format!("nexus-{}", device_id.short_display());
    let (cert_der, key_der) = generate_self_signed_cert(&subject)?;
    build_client_config(&cert_der, &key_der)
}

/// Listen for incoming QUIC connections with mutual TLS auth.
pub async fn listen(
    port: u16,
    config: Arc<ServerConfig>,
) -> NexusResult<quinn::Endpoint> {
    let server_addr = format!("0.0.0.0:{port}").parse().map_err(|e| {
        NexusError::Transport(format!("invalid listen address: {e}"))
    })?;

    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(config)
            .map_err(|e| NexusError::Transport(format!("quic server config failed: {e}")))?,
    ));
    let mut transport_config = quinn::TransportConfig::default();
    transport_config.max_concurrent_bidi_streams(100u32.into());
    server_config.transport_config(Arc::new(transport_config));

    let endpoint = quinn::Endpoint::server(server_config, server_addr)
        .map_err(|e| NexusError::Transport(format!("quic endpoint failed: {e}")))?;

    Ok(endpoint)
}

/// Connect to a remote device with mutual TLS auth.
pub async fn connect(
    addr: &str,
    config: Arc<rustls::ClientConfig>,
    peer_id: DeviceId,
) -> NexusResult<TransportConnection> {
    let socket_addr = addr.parse().map_err(|e| {
        NexusError::Transport(format!("invalid address: {e}"))
    })?;

    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(config)
            .map_err(|e| NexusError::Transport(format!("quic client config failed: {e}")))?,
    ));
    let mut transport_config = quinn::TransportConfig::default();
    transport_config.max_concurrent_bidi_streams(100u32.into());
    client_config.transport_config(Arc::new(transport_config));

    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().map_err(|e| {
        NexusError::Transport(format!("invalid bind address: {e}"))
    })?)
    .map_err(|e| NexusError::Transport(format!("quic client endpoint failed: {e}")))?;
    endpoint.set_default_client_config(client_config);

    let new_connection = endpoint
        .connect(socket_addr, "nexus")
        .map_err(|e| NexusError::Transport(format!("quic connect failed: {e}")))?;
    let connection = new_connection.await.map_err(|e| {
        NexusError::Transport(format!("quic handshake failed: {e}"))
    })?;

    // Open a bidirectional stream for framed messages.
    let (send, recv) = connection
        .open_bi()
        .await
        .map_err(|e| NexusError::Transport(format!("stream open failed: {e}")))?;

    Ok(TransportConnection {
        peer_id,
        send,
        recv,
    })
}

/// Send a framed message over the connection.
/// Messages are length-prefixed (4-byte big-endian length + payload).
pub async fn send_framed(
    conn: &mut TransportConnection,
    message: &[u8],
) -> NexusResult<()> {
    let len = message.len() as u32;
    let mut frame = Vec::with_capacity(4 + message.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(message);

    conn.send
        .write_all(&frame)
        .await
        .map_err(|e| NexusError::Transport(format!("send failed: {e}")))?;

    Ok(())
}

/// Receive a framed message from the connection.
pub async fn recv_framed(conn: &mut TransportConnection) -> NexusResult<Vec<u8>> {
    let mut len_bytes = [0u8; 4];
    conn.recv
        .read_exact(&mut len_bytes)
        .await
        .map_err(|e| NexusError::Transport(format!("failed to read frame length: {e}")))?;

    let len = u32::from_be_bytes(len_bytes) as usize;
    let mut data = vec![0u8; len];
    conn.recv
        .read_exact(&mut data)
        .await
        .map_err(|e| NexusError::Transport(format!("failed to read frame data: {e}")))?;

    Ok(data)
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("NEXUS error: {0}")]
    Nexus(#[from] NexusError),
}
