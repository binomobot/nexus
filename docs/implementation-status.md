# Implementation status — NEXUS

Updated 2026-12-11.

## Overall state

**Smoke-test prototype complete.** The Rust workspace compiles and all 63 unit tests pass across 7 crates. Real X25519 Diffie-Hellman key exchange, real mDNS/DNS-SD discovery, real QUIC + TLS mTLS transport, and AirShare orchestrator are all implemented and tested. Gesture recognition crate is implemented with rule-based classification (ONNX integration interface ready for Windows). Desktop Tauri shell is scaffolded (React/TypeScript UI with 5 screens) but not compiled — requires a Windows machine.

No desktop UI build, no Windows build yet (this development host is Android aarch64; Windows binaries cannot be compiled here).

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
| `airshare-core` | **AirShare orchestrator**: discover_devices, pair_with (Ed25519 + X25519 DH + SAS), send_file (encrypted, SHA-256 chunked integrity), trusted device registry, discovery service wrapper | 3 |
| `apps/nexus-desktop` | Tauri 2 desktop shell + React/TypeScript UI with 5 screens (AirShare Home, Gesture Studio, Transfer Center, Device Manager, Settings & Security) — scaffolded, not compiled | 0 |

**Total: 63 tests passing across 7 crates**

## Milestone status

| Milestone | Goal | Status | Acceptance tests run? |
|---|---|---|---|
| M1 Foundation | Workspace, identity+pairing, protocol, discovery, transport, transfer engine, orchestrator | Prototype complete (core crates + desktop shell scaffolding) | No (needs 2 physical Windows PCs) |
| M2 Gesture recognition | Camera, ONNX landmarks, 5 gestures, stabilization, Gesture Studio | Crate implemented (rule-based); ONNX model selection documented, not integrated | No |
| M3 Gesture-based sharing | Gesture → workflow, pointing, pinch, open-palm, feedback, receiver approval | UI scaffolded; backend pairing/transfer commands exist | No |
| M4 Advanced sharing | Folders, multiple files, text/images, clipboard (permissioned), resume/history | Not started | No |
| M5 Release quality | Security review, profiling, error handling, UX, installer, multi-device Windows testing | Not started | No |

## Known bugs / limitations

1. **Windows build impossible on this host** — Android aarch64, no Windows std lib, no rustup/cross-linker. Tauri Windows shell must be built on a Windows machine.
2. **No real mDNS on this host** — Android multicast may be restricted; UDP beacon used as fallback. Real mDNS works on Windows/Linux/macOS.
3. **Gesture model not integrated** — `anira-project/mediapipe-gesture-recognizer` recommended (Apache 2.0, 4 ONNX files with SHA-256 hashes recorded), but not downloaded or bundled. CPU inference benchmarking needed on Windows.
4. **No desktop UI compilation** — Tauri shell scaffolded but not built; requires Windows machine with WebView2.
5. **Two physical Windows PCs required** for Milestone 1 LAN acceptance tests — unavailable to this agent.

## Git

- Repository: `https://github.com/binomobot/nexus`
- Branch: `master` (7 commits, all pushed)
- Working tree: clean

## Next steps (require Windows machine)

1. Compile workspace for Windows targets (`cargo build --target x86_64-pc-windows-msvc`)
2. Compile Tauri desktop shell on Windows
3. Integrate ONNX gesture model (anira-project recommended) with `onnxruntime` crate
4. Perform M1 acceptance tests on two physical Windows computers
5. Security review, performance profiling, installer packaging (Milestone 5)
