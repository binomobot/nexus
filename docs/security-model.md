# Security model — NEXUS (proposed)

Security is foundational, not optional. This document defines the security posture for AirShare. Nothing here is implemented yet.

## Principles

- Secure defaults. Every new device is untrusted until explicitly paired and trusted.
- No silent access to cameras, microphones, files, or clipboards. All access requires user consent.
- No unrestricted remote filesystem access. Only explicit, approved transfer sessions may write files, and only to validated destinations.
- Mutual authentication: both sides prove identity before application data flows.
- Encryption in transit: TLS 1.3 with mutual authentication.
- Receiver approval: no incoming transfer begins without an explicit accept/reject by the recipient user.
- Defense in depth: authentication + encryption + path validation + rate limits + timeouts + integrity checks.

## Components

### Identity and trust store
- Each device generates a long-term identity key pair on first launch, stored locally (registry).
- Trusted devices are recorded with their public identity fingerprint and permissions.
- Trusted-device management includes listing and revocation; revoked devices are removed from discovery/trust and can no longer initiate transfers.

### Pairing
- QR code or short verification code derived from a session nonce and both identity fingerprints.
- Users confirm the matching code and explicit trust on both devices.
- Pairing requires authorization from both sides; a one-sided request does not create trust.

### Transport
- QUIC + TLS 1.3 mutual authentication.
- Certificate validation against the local trust store; unknown identities cannot complete the handshake.
- Connection timeouts and rate limits (connection attempts, transfer size, message frequency) to mitigate abuse and DoS.

### Transfer safety
- Incoming file paths are validated before writing: reject absolute paths, path traversal (`..`), leading slashes, reserved device names, overlong filenames, and control characters in names.
- Files are written to a temporary staging location; full-file SHA-256 is verified before an atomic move to the final destination with a sanitized name.
- Staging files are cleaned up on completion, cancellation, or failure.
- Corrupted transfers (hash mismatch) are rejected.

### Camera / gesture / clipboard
- Camera frames are processed locally for gesture recognition only; video is never transmitted to other devices.
- Gesture recognition never initiates a transfer automatically; the target and action are always shown and confirmed first (pinch confirmation + open-palm release).
- Clipboard access is gated behind an explicit user permission and can be revoked in Settings.

## Security acceptance criteria

- Unknown device cannot access protected resources or receive private data automatically.
- Pairing requires explicit authorization from both devices.
- Transfers are encrypted (TLS 1.3 + mutual auth).
- Corrupted transfers are rejected by hash verification.
- Receiver can reject an incoming transfer before it starts.
- Path traversal and malicious filenames are blocked.
- Cancellation performs safe cleanup with no residual staging files.
