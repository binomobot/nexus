# Agent instructions — NEXUS

You are working on NEXUS, a Rust + Tauri 2 universal device-connectivity platform. First module: **NEXUS AirShare** (Windows-first MVP). This is a real product to be tested on physical devices, not a demo.

## Core rules (from the project vision)

1. Understand the complete NEXUS vision before implementing anything.
2. Keep long-term vision, MVP scope, implemented features, and planned features clearly distinct. Never blur them.
3. Never silently remove a requirement. Never replace a requested capability with a superficial mockup. Never pretend an incomplete feature is functional.
4. Do not generate the entire application in one uncontrolled operation. Break work into small, verifiable milestones.
5. Explain important architectural decisions. Keep docs and the implementation tracker/status up to date.
6. Prefer stable, free, open-source dependencies. Avoid paid APIs, cloud services, subscriptions. Local-first; no mandatory cloud account.
7. Do not introduce a dependency without explaining its purpose and checking compatibility (including Windows build requirements).
8. Keep networking, security, and transfer logic independent of the desktop UI so Android/Linux/macOS clients can reuse them.
9. Use secure defaults: mutual auth, encrypted transfer, receiver approval, path validation, no silent camera/mic/file/clipboard access.
10. Ask before making major architectural changes. Do not overwrite existing working code without inspecting it first.
11. If a build fails, investigate and fix the root cause; do not hide the error.
12. Do not move to the next milestone until the current one passes its acceptance tests.
13. Preserve future cross-platform compatibility wherever reasonably possible.

## Required verification for every meaningful change

Run and observe:
- `cargo fmt`
- `cargo check`
- `cargo test`
- Appropriate integration tests
- Error-handling and security-implication review
- Regression check on existing functionality

Test real network communication between two physical devices, not just mocked interfaces. Never claim tests passed unless executed and observed.

## Workspace (planned)

Rust workspace under `nexus/`:
- `crates/nexus-core` — types, events, lifecycle, config
- `crates/nexus-identity` — device identity, keys, trust store
- `crates/nexus-discovery` — mDNS/DNS-SD LAN discovery
- `crates/nexus-pairing` — QR / short-code pairing, mutual auth
- `crates/nexus-transport` — QUIC + TLS 1.3 abstraction
- `crates/nexus-protocol` — transfer framing & messages
- `crates/nexus-transfer` — transfer engine, resume, integrity, cancellation
- `crates/nexus-gesture` — ONNX hand-landmark pipeline, recognition, stabilization
- `crates/nexus-camera` — camera abstraction, local frame delivery
- `crates/nexus-clipboard` — clipboard engine (user-permissioned)
- `crates/nexus-registry` — SQLite device registry
- `crates/nexus-security` — certs, mutual auth, path validation, rate limits, timeouts
- `src-tauri/` — Tauri 2 shell + React/TypeScript UI (5 screens)

## Environment constraint (read before touching build config)

This development host is Android aarch64-linux-android. Windows targets are known to rustc but the Windows std library is not installed and there is no rustup or cross-linker here. Windows binaries cannot be compiled on this host. Develop and test core crates on the Android host; build the Tauri Windows shell on a Windows machine.

## Open decisions

Logged in `docs/architecture.md` and `docs/implementation-roadmap.md`. Resolve those before touching related code (pairing method, gesture model, git repo, Windows build path).
