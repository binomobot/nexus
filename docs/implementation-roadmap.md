# Implementation roadmap — NEXUS (proposed)

Milestones follow the sequence in the product vision. Status column reflects today: nothing is implemented.

## Host/target constraint

This development host is Android aarch64-linux-android; Windows binaries cannot be compiled here (no Windows std lib, no rustup/cross-linker). Core Rust crates are developed and tested on the Android host; the Tauri Windows shell is built on a Windows machine. Two physical Windows PCs are required for Milestone 1 acceptance tests — I do not have access to them; you or your hardware must perform those tests.

## Milestone 1 — Foundation (not started)

Goals:
- Initialize the Rust workspace and project conventions
- Build the Tauri 2 desktop shell
- Local network discovery (mDNS/DNS-SD)
- Device identity and pairing (QR / short code, mutual auth)
- Authenticated, encrypted file transfer (TLS 1.3)
- SQLite device registry
- Test with two physical Windows computers

Acceptance criteria (observed):
- Two Windows PCs on the same LAN discover each other automatically (name, OS, status, capabilities, trust)
- Unknown devices cannot access protected resources; no auto-receive of private data
- Pairing requires explicit authorization from both devices
- Direct encrypted file transfer between the two PCs
- Transfer progress, speed, cancellation, error feedback
- Integrity verification via file hash; corrupted transfers rejected
- Interrupted transfers can resume
- Receiver can approve/reject an incoming transfer
- Path traversal / malicious filenames blocked
- `cargo fmt`, `cargo check`, `cargo test` pass; integration tests for real network comms executed
- Premium UI with the 5 required screens; no fake device data

## Milestone 2 — Gesture recognition (not started)

Goals:
- Camera integration (local frame delivery only)
- Hand-landmark detection (ONNX)
- Five-gesture recognition
- Gesture confidence and stabilization
- Gesture Studio interface

## Milestone 3 — Gesture-based sharing (not started)

Goals:
- Connect gestures to the AirShare workflow
- Device selection via pointing
- Pinch confirmation
- Open-palm release action
- Clear visual feedback and receiver approval

## Milestone 4 — Advanced sharing (not started)

Goals:
- Folder transfer
- Multiple-file transfer
- Text and image sharing
- Clipboard synchronization with user permission
- Transfer recovery and history improvements

## Milestone 5 — Release quality (not started)

Goals:
- Security review
- Performance profiling
- Error handling
- UX improvements
- Installer and release packaging
- Testing on multiple Windows devices

## Future milestones (not planned in detail)

- Android companion
- Linux and macOS support
- Secure remote-network connectivity (relay/VPN)
- Additional NEXUS modules (Connect, Control, AI, Remote, IoT, Clipboard, Automation)

## Known open items affecting the roadmap

- Windows build path from this Android host (see Milestone 1 constraint)
- Gesture ONNX model selection and license
- Pairing method (QR vs short code vs both)
- Access to two physical Windows PCs for acceptance testing
