# Protocol specification — NEXUS (proposed, high-level)

This spec describes the wire-level behavior of the NEXUS protocol used by AirShare. It is a **design document**, not an implementation. Nothing here is implemented yet.

## Goals

- Mutual device authentication before any application data flows.
- Encrypted communication (TLS 1.3).
- Local-network discovery without central coordination.
- Simple, explicit pairing (QR code or short verification code) with confirmation on both sides.
- Framed, resumable, integrity-checked file transfer.
- Receiver approval gate before any incoming transfer begins.

## Layering

```
Application (transfer/gesture/clipboard messages)
  ↳ NEXUS Protocol (framing, message types, sequence, acks)
    ↳ Transport (QUIC stream + TLS 1.3, mutual auth)
      ↳ mDNS/DNS-SD (discovery → device identity/address)
```

## 1. Discovery (mDNS/DNS-SD)

- Devices advertise `_nexus._tcp.local` with TXT containing: device name, OS, capabilities, public identity key fingerprint, pairing status.
- Listeners browse the same service type and build the nearby-device list.
- Unknown devices are displayed but receive no private data and cannot initiate transfers until paired/trusted.

## 2. Device identity

- Each device generates a long-term identity key pair on first launch (stored in the local registry, protected by the OS).
- Identity is represented by the public key fingerprint, shown to users during pairing.

## 3. Pairing (mutual authentication)

- Initiator displays a QR code or short verification code derived from a session nonce and both identity fingerprints.
- Recipient scans/enters the code; both devices display the same code for user confirmation.
- Explicit "trust" confirmation required on **both** devices before a trusted relationship is recorded.
- Result: each device stores the other's public identity in its trust store with permissions.

## 4. Transport

- QUIC over TLS 1.3 with mutual authentication (client and server present identity certificates/keys).
- One QUIC connection per device pair; multiple logical streams multiplexed (control, transfer data, gestures not transmitted over network).
- Connection timeouts and rate limits enforced by `nexus-security`.
- No unrestricted remote filesystem access — only explicit, approved transfer sessions.

## 5. Transfer protocol

- Sender initiates a transfer session: `TRANSFER_REQUEST` with file list, sizes, names, hashes (SHA-256), total size.
- Receiver applies `nexus-security` path validation: reject absolute paths, `..`, leading slashes, reserved names, overlong filenames; sanitize metadata.
- Receiver presents an approve/reject dialog to the user. No transfer begins without approval.
- On approval, data streams over QUIC in chunks. Each chunk carries an offset and SHA-256 chunk hash.
- Receiver writes to a temporary staging file; on completion, verifies the full-file SHA-256, then atomically moves to the final destination with validated name.
- Progress, speed, and errors reported to both UI sides.
- Either side may cancel; cancellation triggers safe cleanup of staging files and partial state.

## 6. Interruption recovery / resumption

- Transfer state (session id, offset, file hashes, peer identity) persisted in the SQLite registry.
- On reconnect, sender and receiver reconcile offset and resume from the last verified chunk rather than restarting.
- Corrupted or mismatched hashes cause the transfer to be rejected and optionally restarted from the last good chunk.

## 7. Security properties

- Confidentiality and integrity via TLS 1.3 + per-chunk hashes.
- Authentication: both devices prove identity before transfer.
- Authorization: no transfer without receiver approval; trusted-device list enforced; revocation supported.
- No silent camera/microphone/file/clipboard access; camera frames processed locally only.

## Out of scope for MVP

- Relay / VPN traversal for different networks (future NEXUS Remote).
- AI assistant integration (future NEXUS AI).
- IoT protocols (future NEXUS IoT).
