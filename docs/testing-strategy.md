# Testing strategy — NEXUS (proposed)

Nothing here is executed yet. All tests must be run and observed before a milestone is considered complete.

## Test levels

1. **Unit tests** — within each Rust crate (logic, parsing, state machines, hashing).
2. **Integration tests** — real behavior across crate boundaries:
   - mDNS discovery between two endpoints on a LAN
   - Pairing handshake (mutual auth) between two endpoints
   - Encrypted file transfer end-to-end between two endpoints
   - Transfer interruption and resumption
   - Hash mismatch rejection (corrupted transfer)
   - Path-traversal / malicious filename rejection
   - Receiver approve/reject gate
   - Rate limits and connection timeouts
3. **Gesture tests** — recognition accuracy, stabilization, confidence thresholds, cooldowns, accidental-gesture prevention (synthetic landmark sequences; camera-in-loop where possible).
4. **UI tests** — Tauri command handlers, screen rendering, no fake data leakage into production code.

## Device testing requirement

Per the project vision, network communication must be tested between **two physical devices**, not mocked interfaces. Milestone 1 specifically requires two physical Windows computers on the same LAN. This development host is a single Android device, so I cannot execute those two-PC tests myself — you or your Windows hardware must perform them and report results.

## Testable on this Android host today

- Core Rust crate unit tests (compiled for aarch64-linux-android)
- Loopback / single-device transport tests (two instances on the device)
- Discovery behavior via multicast on the local network (single device, two instances)
- `cargo fmt`, `cargo check`, `cargo test` on core crates

## Not testable here

- Windows binary compilation
- Two-PC Windows LAN acceptance tests
- Tauri Windows shell / WebView2 behavior
- Windows firewall / mDNS permissions on Windows

## Gates

- `cargo fmt`, `cargo check`, `cargo test` pass for every change
- Integration tests for real network communication executed on physical devices
- Security review passed before Milestone 5 release
- No feature marked "implemented" unless implemented and tested
