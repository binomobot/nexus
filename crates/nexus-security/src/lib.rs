//! NEXUS cryptography: Ed25519 identities, X25519 authenticated key exchange,
//! signing, and short authentication string (SAS) derivation.
//!
//! All operations are pure Rust and cross-platform.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::getrandom;
use hmac::{Hmac, Mac};
use nexus_core::{DeviceId, NexusError, NexusResult};
use serde::{Deserialize, Serialize};
use serde_json;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

/// Size of the short authentication string in digits.
pub const SAS_DIGITS: usize = 6;

/// A persistent Ed25519 identity for a NEXUS device.
#[derive(Debug, Clone)]
pub struct Identity {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
}

impl Identity {
    /// Generate a new random Ed25519 identity using getrandom for entropy.
    pub fn generate() -> NexusResult<Self> {
        let mut key_bytes = [0u8; 32];
        getrandom(&mut key_bytes)
            .map_err(|e| NexusError::Crypto(format!("RNG failure: {e}")))?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        Ok(Self {
            signing_key,
            verifying_key,
        })
    }

    /// Derive the stable DeviceId from this identity's public key.
    pub fn device_id(&self) -> DeviceId {
        device_id_from_public_key(&self.verifying_key)
    }

    /// Sign an arbitrary message byte string.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    /// Serialize the public verifying key to 32 bytes.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }
}

/// Derive the stable DeviceId (SHA-256 of the serialized Ed25519 public key).
pub fn device_id_from_public_key(verifying_key: &VerifyingKey) -> DeviceId {
    let mut hasher = Sha256::new();
    hasher.update(verifying_key.to_bytes());
    let result = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result);
    DeviceId::from_bytes(bytes)
}

/// An ephemeral X25519 key pair for authenticated key exchange.
///
/// Uses real X25519 Diffie-Hellman via `x25519-dalek`. The secret key is
/// zeroized on drop via `ZeroizeOnDrop` (implemented by `EphemeralSecret`).
pub struct EphemeralKeyPair {
    pub secret: EphemeralSecret,
    pub public: X25519PublicKey,
}

impl EphemeralKeyPair {
    /// Generate a new ephemeral X25519 key pair using system entropy.
    pub fn generate() -> Self {
        let secret = EphemeralSecret::random();
        let public = X25519PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Serialize the public key to 32 bytes for transmission over the wire.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }
}

/// Perform X25519 Diffie-Hellman key exchange.
///
/// Consumes our ephemeral secret (X25519 DH is single-use) and combines it
/// with the peer's ephemeral public key to produce a 32-byte shared secret.
pub fn shared_secret(our_secret: EphemeralSecret, peer_public: &X25519PublicKey) -> [u8; 32] {
    our_secret.diffie_hellman(peer_public).to_bytes()
}

/// Deserialize a 32-byte X25519 public key received over the wire.
pub fn deserialize_public_key(bytes: &[u8; 32]) -> NexusResult<X25519PublicKey> {
    Ok(X25519PublicKey::from(*bytes))
}

/// Derive a short authentication string (SAS) from a shared secret.
/// Returns a 6-digit numeric code as a string with leading zeros preserved.
pub fn derive_sas(shared_secret: &[u8; 32]) -> String {
    // Use the first 3 bytes (24 bits) -> mod 1_000_000 gives 6 digits.
    let value =
        u32::from_le_bytes([shared_secret[0], shared_secret[1], shared_secret[2], 0]) % 1_000_000;
    format!("{:06}", value)
}

/// Derive symmetric encryption keying material from a shared secret using
/// HMAC-based extract-then-expand (HKDF-like, SHA-256) to avoid a heavy dependency.
pub fn derive_keying_material(
    shared_secret: &[u8; 32],
    salt: &[u8],
    info: &[u8],
    out_len: usize,
) -> Vec<u8> {
    type HmacSha256 = Hmac<Sha256>;

    // Extract
    let mut mac = HmacSha256::new_from_slice(salt).expect("HMAC accepts any key length");
    mac.update(shared_secret);
    let prk = mac.finalize().into_bytes();

    // Expand
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u8 = 1;
    let mut t: Vec<u8> = Vec::new();
    while out.len() < out_len {
        let mut mac = HmacSha256::new_from_slice(&prk).expect("HMAC key length OK");
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// How pairing was initiated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairingMethod {
    QrCode,
    ShortCode,
}

/// The pairing transcript that both devices sign and exchange.
/// Binding identities, ephemeral keys, protocol version, and negotiated parameters
/// prevents downgrade and impersonation attacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingTranscript {
    pub protocol_version: u16,
    pub initiator_device_id: DeviceId,
    pub responder_device_id: DeviceId,
    pub initiator_ephemeral_public: [u8; 32],
    pub responder_ephemeral_public: [u8; 32],
    pub nonce: [u8; 32],
    pub pairing_method: PairingMethod,
}

/// Signed pairing evidence produced by one device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingEvidence {
    pub transcript: PairingTranscript,
    pub signature: Vec<u8>, // Ed25519 signature (64 bytes)
}

impl PairingEvidence {
    /// Sign a transcript with the given identity.
    pub fn sign(transcript: &PairingTranscript, identity: &Identity) -> Self {
        let encoded = serde_json::to_vec(transcript).expect("transcript serializes");
        let mut hasher = Sha256::new();
        hasher.update(&encoded);
        let digest = hasher.finalize();
        let signature = identity.sign(&digest);
        Self {
            transcript: transcript.clone(),
            signature: signature.to_bytes().to_vec(),
        }
    }

    /// Verify the evidence signature against the claimed device identity (raw public key bytes).
    pub fn verify(&self, public_key_bytes: &[u8; 32]) -> NexusResult<()> {
        let verifying_key = VerifyingKey::from_bytes(public_key_bytes)
            .map_err(|e| NexusError::Crypto(format!("invalid verifying key: {e}")))?;
        let encoded = serde_json::to_vec(&self.transcript).expect("transcript serializes");
        let mut hasher = Sha256::new();
        hasher.update(&encoded);
        let digest = hasher.finalize();
        let sig_array: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|e| NexusError::Crypto(format!("invalid signature length: {e}")))?;
        let signature = Signature::from_bytes(&sig_array);
        verifying_key
            .verify(&digest, &signature)
            .map_err(|e| NexusError::Crypto(format!("signature verification failed: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_protocol::PROTOCOL_VERSION;

    #[test]
    fn identity_generate_creates_unique_ids() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        assert_ne!(a.device_id(), b.device_id());
        assert_ne!(a.public_key_bytes(), b.public_key_bytes());
    }

    #[test]
    fn identity_sign_and_verify() {
        let identity = Identity::generate().unwrap();
        let message = b"pairing transcript hash";
        let sig = identity.sign(message);
        let pk = identity.public_key_bytes();
        let verifying_key = VerifyingKey::from_bytes(&pk).unwrap();
        assert!(verifying_key.verify(message, &sig).is_ok());
    }

    #[test]
    fn derive_sas_is_six_digits() {
        let ss = [0x12u8; 32];
        let sas = derive_sas(&ss);
        assert_eq!(sas.len(), 6);
        assert!(sas.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn derive_sas_deterministic() {
        let mut ss = [0u8; 32];
        ss[0] = 0xde;
        ss[1] = 0xad;
        ss[2] = 0xbe;
        ss[3] = 0xef;
        let sas1 = derive_sas(&ss);
        let sas2 = derive_sas(&ss);
        assert_eq!(sas1, sas2);
    }

    #[test]
    fn derive_keying_material_produces_output() {
        let ss = [0x42u8; 32];
        let key = derive_keying_material(&ss, b"salt", b"info", 32);
        assert_eq!(key.len(), 32);
        let key2 = derive_keying_material(&ss, b"salt", b"info", 32);
        assert_eq!(key, key2);
        // Different salt -> different output
        let key3 = derive_keying_material(&ss, b"other", b"info", 32);
        assert_ne!(key, key3);
    }

    #[test]
    fn ephemeral_keypair_generate_creates_unique_pairs() {
        let a = EphemeralKeyPair::generate();
        let b = EphemeralKeyPair::generate();
        assert_ne!(a.public_bytes(), b.public_bytes());
    }

    #[test]
    fn shared_secret_matches_both_sides() {
        // Alice and Bob each generate ephemeral key pairs.
        let alice_sk = EphemeralSecret::random();
        let alice_pk = X25519PublicKey::from(&alice_sk);
        let bob_sk = EphemeralSecret::random();
        let bob_pk = X25519PublicKey::from(&bob_sk);

        // Alice computes shared secret from her secret + Bob's public key.
        let alice_ss = shared_secret(alice_sk, &bob_pk);
        // Bob computes shared secret from his secret + Alice's public key.
        let bob_ss = shared_secret(bob_sk, &alice_pk);

        // Both sides must derive the same shared secret.
        assert_eq!(alice_ss, bob_ss);
        assert_ne!(alice_ss, [0u8; 32]);
    }

    #[test]
    fn shared_secret_differs_for_different_peers() {
        let sk_a = EphemeralSecret::random();
        let pk_a = X25519PublicKey::from(&sk_a);
        let sk_b = EphemeralSecret::random();
        let pk_b = X25519PublicKey::from(&sk_b);
        let sk_c = EphemeralSecret::random();
        let _pk_c = X25519PublicKey::from(&sk_c);

        let ss_ab = shared_secret(sk_a, &pk_b);
        let ss_ac = shared_secret(sk_c, &pk_a);

        assert_ne!(ss_ab, ss_ac);
    }

    #[test]
    fn deserialize_public_key_valid() {
        let pair = EphemeralKeyPair::generate();
        let deserialized = deserialize_public_key(&pair.public_bytes()).unwrap();
        assert_eq!(deserialized.to_bytes(), pair.public_bytes());
    }

    #[test]
    fn pairing_evidence_sign_and_verify() {
        let initiator = Identity::generate().unwrap();
        let responder = Identity::generate().unwrap();
        let mut nonce = [0u8; 32];
        getrandom(&mut nonce).unwrap();

        let transcript = PairingTranscript {
            protocol_version: PROTOCOL_VERSION,
            initiator_device_id: initiator.device_id(),
            responder_device_id: responder.device_id(),
            initiator_ephemeral_public: [1u8; 32],
            responder_ephemeral_public: [2u8; 32],
            nonce,
            pairing_method: PairingMethod::ShortCode,
        };

        let evidence = PairingEvidence::sign(&transcript, &initiator);
        // Verification with initiator's public key should succeed
        assert!(evidence.verify(&initiator.public_key_bytes()).is_ok());
        // Verification with responder's public key should fail
        assert!(evidence.verify(&responder.public_key_bytes()).is_err());
    }

    #[test]
    fn pairing_evidence_tampered_transcript_fails() {
        let identity = Identity::generate().unwrap();
        let mut nonce = [0u8; 32];
        getrandom(&mut nonce).unwrap();

        let transcript = PairingTranscript {
            protocol_version: PROTOCOL_VERSION,
            initiator_device_id: identity.device_id(),
            responder_device_id: identity.device_id(),
            initiator_ephemeral_public: [1u8; 32],
            responder_ephemeral_public: [2u8; 32],
            nonce,
            pairing_method: PairingMethod::QrCode,
        };

        let evidence = PairingEvidence::sign(&transcript, &identity);
        assert!(evidence.verify(&identity.public_key_bytes()).is_ok());

        // Tamper with the transcript
        let mut tampered = evidence.clone();
        tampered.transcript.nonce[0] ^= 0xff;
        assert!(tampered.verify(&identity.public_key_bytes()).is_err());
    }
}
