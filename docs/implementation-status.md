# Implementation status — NEXUS

Updated 2026-12-11. This is a tracking document; it records plans, not working code.

## Overall state

**Planning phase. No application code has been written.** No feature is implemented or tested.

The documentation suite (README, AGENTS.md, product-requirements, architecture, protocol-spec, security-model, implementation-roadmap, testing-strategy) has been drafted as proposals pending your approval of the open decisions.

## Milestone status

| Milestone | Goal | Status | Acceptance tests run? |
|---|---|---|---|
| M1 Foundation | Workspace, Tauri shell, mDNS, identity+pairing, encrypted transfer, SQLite registry | Not started | No |
| M2 Gesture recognition | Camera, ONNX landmarks, 5 gestures, stabilization, Gesture Studio | Not started | No |
| M3 Gesture-based sharing | Gesture → workflow, pointing, pinch, open-palm, feedback, receiver approval | Not started | No |
| M4 Advanced sharing | Folders, multiple files, text/images, clipboard (permissioned), resume/history | Not started | No |
| M5 Release quality | Security review, profiling, error handling, UX, installer, multi-device Windows testing | Not started | No |

## Known bugs / limitations

- None recorded yet (no code exists).

## Open decisions (blocking implementation start)

1. Windows-first MVP developed on an Android host — Windows binaries cannot be compiled here; approve building the Tauri Windows shell on a Windows machine, or accept an Android-first proof of concept.
2. No access to two physical Windows PCs — Milestone 1 two-PC LAN acceptance tests must be performed by you or on your hardware.
3. Gesture ONNX model selection + license check.
4. Pairing method: QR code, short verification code, or both.
5. Git repository initialization and canonical location.
6. Final crate structure approval.

## Next step

Once you approve the open decisions, the first concrete work is the **Nexus smoke-test prototype**: two Rust binaries (send/recv) compiled on this Android host that discover via mDNS, perform a mutual-auth handshake, transfer a small file, verify SHA-256 integrity, and support cancel — exercised through observable `cargo test` integration tests. This validates discovery, identity, transport, encryption, and integrity before any UI, Tauri, or Windows work.
