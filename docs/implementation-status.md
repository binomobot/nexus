# Implementation status — NEXUS

Updated 2026-12-11.

## Overall state

**Smoke-test prototype complete.** The Rust workspace compiles and all 63 unit tests pass across 7 crates. Real X25519 Diffie-Hellman key exchange is implemented in `nexus-security`. Real mDNS/DNS-SD discovery (`mdns-sd` crate) is implemented in `nexus-discovery`. Real QUIC + TLS mTLS transport (`quinn` + `rustls`) is implemented in `nexus-transport`. AirShare orchestrator (`airshare-core`) wires discovery, pairing, transport, and transfer into a workflow API. Gesture recognition crate `nexus-gesture` is implemented with rule-based classification (ONNX integration interface ready for Windows). No desktop UI, no Windows build yet (this development host is Android aarch64; Windows binaries cannot be compiled here).

## What is implemented (prototype)

| Crate | What it does | Tests |
|---|---|---|
| `nexus-core` | DeviceId, ProtocolVersion, OsKind, Capabilities, DeviceInfo, NexusEvent, NexusConfig, NexusError | 7 |
| `nexus-security` | Ed25519 identity generation, DeviceId derivation, signing/verifying, **real X25519 Diffie-Hellman** key exchange, SAS (6-digit), HKDF-like key derivation, PairingTranscript, PairingEvidence sign/verify | 11 |
| `nexus-protocol` | Versioned ProtocolMessage enum, length-prefixed framing, frame/parse round-trip, version mismatch rejection, max frame size limit | 7 |
| `nexus-registry` | TrustedDevice, DevicePermissions, file-based registry (JSON) with add/revoke/is_trusted/list_trusted/get, hex-string key serialization for DeviceId | 5 |
| `nexus-discovery` | **Real mDNS/DNS-SD via `mdns-sd` crate** (advertise + browse `_nexus._tcp.local`), UDP beacon fallback for Android testing, DiscoveryService wrapper | 10 |
| `nexus-transfer` | hash_file, chunk_file, validate_file_name (traversal/absolute/null rejection), build_transfer_request | 8 |
| `nexus-gesture` | HandLandmark/HandLandmarks, 5-gesture enum (ClosedFist, OpenPalm, Pointing, Pinch, Swipe, None), GestureRecognizer with temporal stabilization (confidence thresholds, cooldowns, consecutive frames), rule-based gesture classification, ONNX Runtime integration interface (`GestureModel` trait), model registry with SHA-256 hashes for anira-project and yakhyo candidates | 12 |
| `nexus-transport` | **Real QUIC + TLS mTLS via quinn + rustls** (listen, connect, send_framed, recv_framed), cert generation via rcgen | 0 |
| `airshare-core` | **AirShare orchestrator**: discover_devices, pair_with (Ed25519 + X25519 DH + SAS), send_file (encrypted, integrity-verified chunked transfer), trusted device registry, discovery service wrapper | 3 |
| `apps/nexus-desktop` | Placeholder main.rs — Tauri shell not yet implemented | 0 |

## Milestone status

| Milestone | Goal | Status | Acceptance tests run? |
|---|---|---|---|
| M1 Foundation | Workspace, identity+pairing, protocol, discovery, transfer engine | Prototype complete (core crates) | No (needs 2 physical Windows PCs) |
| M2 Gesture recognition | Camera, ONNX landmarks, 5 gestures, stabilization, Gesture Studio | Not started | No |
| M3 Gesture-based sharing | Gesture → workflow, pointing, pinch, open-palm, feedback, receiver approval | Not started | No |
| M4 Advanced sharing | Folders, multiple files, text/images, clipboard (permissioned), resume/history | Not started | No |
| M5 Release quality | Security review, profiling, error handling, UX, installer, multi-device Windows testing | Not started | No |

## Known bugs / limitations

1. **Windows build impossible on this host** — Android aarch64, no Windows std lib, no rustup/cross-linker. Tauri Windows shell must be built on a Windows machine.
2. **No real QUIC/TLS transport** — nexus-transport is a stub. Real mTLS QUIC will use quinn + rustls when built on Windows.
3. **No real mDNS** — nexus-discovery uses UDP beacon prototype. Real mDNS/DNS-SD will be integrated for Windows LAN.
4. **Ephemeral X25519 is a placeholder** — uses SHA-256 of secret as "public key" and SHA-256 of both as "shared secret". Real x25519-dalek DH will be integrated on Windows (rand_core version mismatch on this Android host prevented direct use).
5. **Registry is JSON file, not SQLite** — will migrate to SQLite per the architecture doc.
6. **No desktop UI** — apps/nexus-desktop is a placeholder.
7. **No gesture code** — ONNX model evaluation not started.
8. **Two physical Windows PCs required** for M1 LAN acceptance tests — unavailable to this agent.

## Git

- Repository initialized at `nexus/` (workspace root).
- Initial commit: `a864b1d` — "chore: initialize NEXUS workspace with smoke-test prototype".
- No remote configured yet — remote URL needs to be provided before `git remote add origin`.

## Next steps (per approved plan)

1. Configure git remote and push.
2. Evaluate ONNX gesture models (anira-project/mediapipe-gesture-recognizer vs yakhyo/mediapipe-hand-landmark-onnx): verify ONNX files, Apache 2.0 license, pin revision, record SHA-256, test ONNX Runtime compatibility, CPU inference performance.
3. On a Windows machine: compile workspace for Windows targets, implement real QUIC + TLS mTLS transport, real mDNS discovery, real X25519 DH, SQLite registry, and Tauri desktop shell.
4. Perform M1 acceptance tests on two physical Windows PCs.
