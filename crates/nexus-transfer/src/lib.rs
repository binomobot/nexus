//! NEXUS transfer engine: chunked, integrity-verified, resumable file transfer.
//!
//! Prototype implementation coordinates transfer state. Production adds
//! real QUIC stream I/O and resumable temporary-file staging.

use nexus_core::{DeviceId, NexusError, NexusResult};
use nexus_protocol::TransferRequest;
use sha2::{Digest, Sha256};
use std::path::Path;

/// State of a single transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferState {
    Requested,
    Accepted,
    InProgress { offset: u64 },
    Completed,
    Failed(String),
    Cancelled,
}

/// Metadata for an inbound or outbound transfer.
#[derive(Debug, Clone)]
pub struct TransferMetadata {
    pub transfer_id: u64,
    pub peer_id: DeviceId,
    pub file_name: String,
    pub file_size: u64,
    pub file_hash: [u8; 32],
    pub state: TransferState,
}

/// Compute SHA-256 of a file.
pub fn hash_file(path: &Path) -> NexusResult<[u8; 32]> {
    let data = std::fs::read(path).map_err(|e| NexusError::Io(e))?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    let result = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result);
    Ok(bytes)
}

/// Split a file into chunks for transfer.
pub fn chunk_file(path: &Path, chunk_size: usize) -> NexusResult<Vec<Vec<u8>>> {
    let data = std::fs::read(path).map_err(|e| NexusError::Io(e))?;
    let mut chunks = Vec::new();
    for i in (0..data.len()).step_by(chunk_size) {
        let end = (i + chunk_size).min(data.len());
        chunks.push(data[i..end].to_vec());
    }
    Ok(chunks)
}

/// Validate an incoming file name against path traversal and malicious names.
pub fn validate_file_name(file_name: &str) -> NexusResult<()> {
    if file_name.is_empty() {
        return Err(NexusError::PathRejected("empty file name".into()));
    }
    if file_name.contains("..") {
        return Err(NexusError::PathRejected(
            "path traversal detected in file name".into(),
        ));
    }
    if file_name.starts_with('/') || file_name.starts_with('\\') {
        return Err(NexusError::PathRejected(
            "absolute path in file name".into(),
        ));
    }
    if file_name.contains('\0') {
        return Err(NexusError::PathRejected("null byte in file name".into()));
    }
    Ok(())
}

/// Build a TransferRequest from a local file.
pub fn build_transfer_request(
    transfer_id: u64,
    sender_device_id: DeviceId,
    path: &Path,
) -> NexusResult<TransferRequest> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| NexusError::PathRejected("invalid file name".into()))?
        .to_string();
    validate_file_name(&file_name)?;
    let metadata = std::fs::metadata(path).map_err(|e| NexusError::Io(e))?;
    let file_size = metadata.len();
    let file_hash = hash_file(path)?;
    let chunk_count = ((file_size as usize + 65535) / 65536).max(1) as u32;
    Ok(TransferRequest {
        transfer_id,
        sender_device_id,
        file_name,
        file_size,
        file_hash,
        chunk_count,
        protocol_version: nexus_protocol::PROTOCOL_VERSION,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error("NEXUS error: {0}")]
    Nexus(#[from] NexusError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn hash_file_is_deterministic() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "hello nexus").unwrap();
        let hash1 = hash_file(file.path()).unwrap();
        let hash2 = hash_file(file.path()).unwrap();
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, [0u8; 32]);
    }

    #[test]
    fn hash_file_changes_with_content() {
        let mut file1 = NamedTempFile::new().unwrap();
        writeln!(file1, "content A").unwrap();
        let mut file2 = NamedTempFile::new().unwrap();
        writeln!(file2, "content B").unwrap();
        let hash1 = hash_file(file1.path()).unwrap();
        let hash2 = hash_file(file2.path()).unwrap();
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn chunk_file_splits_correctly() {
        let mut file = NamedTempFile::new().unwrap();
        for i in 0..100u8 {
            file.write_all(&[i]).unwrap();
        }
        let chunks = chunk_file(file.path(), 30).unwrap();
        assert_eq!(chunks.len(), 4); // 100 bytes / 30 = 3 full + 1 partial
        let total: usize = chunks.iter().map(|c| c.len()).sum();
        assert_eq!(total, 100);
    }

    #[test]
    fn chunk_file_empty() {
        let file = NamedTempFile::new().unwrap();
        let chunks = chunk_file(file.path(), 65536).unwrap();
        assert_eq!(chunks.len(), 0);
    }

    #[test]
    fn validate_file_name_rejects_traversal() {
        assert!(validate_file_name("../etc/passwd").is_err());
        assert!(validate_file_name("..\\..\\windows").is_err());
        assert!(validate_file_name("/etc/passwd").is_err());
        assert!(validate_file_name("\\\\server\\share").is_err());
        assert!(validate_file_name("").is_err());
        assert!(validate_file_name("name\0withnull").is_err());
    }

    #[test]
    fn validate_file_name_allows_safe_names() {
        assert!(validate_file_name("document.pdf").is_ok());
        assert!(validate_file_name("folder/image.png").is_ok());
        assert!(validate_file_name("my file (1).txt").is_ok());
    }

    #[test]
    fn build_transfer_request_from_file() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "test file content for nexus transfer").unwrap();
        let path = file.path().to_path_buf();

        let req = build_transfer_request(1, DeviceId::from_bytes([5u8; 32]), &path).unwrap();
        assert_eq!(req.transfer_id, 1);
        assert_eq!(req.file_name, file.path().file_name().unwrap().to_str().unwrap());
        assert!(req.file_size > 0);
        assert_eq!(req.protocol_version, nexus_protocol::PROTOCOL_VERSION);
        assert_eq!(req.chunk_count, ((req.file_size as usize + 65535) / 65536).max(1) as u32);

        // Verify file_hash matches actual hash
        let actual_hash = hash_file(&path).unwrap();
        assert_eq!(req.file_hash, actual_hash);
    }

    #[test]
    fn build_transfer_request_rejects_traversal() {
        assert!(validate_file_name("../evil").is_err());
    }
}
