# Architecture — NEXUS (proposed, pending approval)

This document proposes the technical architecture. It is a **proposal** — several open decisions are listed at the end and need your approval before implementation.

## Guiding structure

- **Rust** for the application core (memory safety, performance, concurrency, cross-platform potential).
- **Tauri 2** for the desktop shell; **React + TypeScript** for the UI.
- **SQLite** for local device/application data; **Tokio** for async.
- **QUIC + TLS 1.3 with mutual authentication** for suitable high-performance transfers.
- **mDNS/DNS-SD** for local network discovery.
- **ONNX Runtime** (or another replaceable inference solution) for hand-landmark gesture recognition.
- Platform-specific adapters where required.

Networking, security, and transfer logic are kept **independent of the desktop UI** so Android, Linux, and macOS clients can reuse the protocol later.

## Proposed Rust workspace

```
nexus/
  Cargo.toml                      (workspace root)
  crates/
    nexus-core        — shared types, events, app lifecycle, config
    nexus-identity    — device identity, key generation, trust store
    nexus-discovery   — mDNS/DNS-SD LAN device discovery
    nexus-pairing     — QR code / short-code pairing, mutual authentication
    nexus-transport   — QUIC + TLS 1.3 abstraction, connection pooling
    nexus-protocol    — transfer framing and protocol messages
    nexus-transfer    — transfer engine, interruption recovery, resumption, integrity, cancellation
    nexus-gesture     — hand-landmark inference pipeline, five-gesture recognition, stabilization
    nexus-camera      — camera abstraction, local frame delivery (frames never leave the device)
    nexus-clipboard   — clipboard engine, gated by user permission
    nexus-registry    — SQLite device registry (paired/trusted devices, permissions)
    nexus-security    — certificates, mutual auth, path validation, rate limits, timeouts
  src-tauri/          — Tauri 2 shell + React/TypeScript UI, Tauri command handlers
    src/              — Rust backend (commands, state management)
    src-gui/          — React + TypeScript frontend
```

Rationale for UI-independence: the transfer protocol, discovery, pairing, and security are pure Rust with no Tauri/React dependency. A future Android or Linux client can link the same crates and build its own UI.

## UI screens (React + TypeScript, dark premium theme)

1. AirShare Home — discovered/trusted devices, connection status
2. Gesture Studio — camera preview, gesture feedback, sensitivity, camera privacy
3. Transfer Center — active/completed transfers, speed, progress, errors, retry, resume
4. Device Manager — nearby/paired devices, trust management, permissions
5. Settings & Security — network discovery, privacy, clipboard permissions, receiving, security

Communication between UI and core happens through Tauri commands; the UI never touches the network or filesystem directly.

## Cross-platform notes

Core crates target any Rust-supported platform. The Tauri desktop shell targets Windows first (MVP); WebView2 on Windows provides the web view. Android/Linux/macOS shells are future milestones.

## Open decisions (need approval)

1. **Host vs. target:** development is on Android aarch64; the Windows std library is not installed and there is no rustup/cross-linker here. Windows binaries cannot be compiled on this host. Approve developing core crates on Android and building the Tauri Windows shell on a Windows machine — or accept an Android-first proof of concept.
2. **Gesture model:** which free, small, redistributable ONNX hand-landmark model? License and size need checking. ONNX Runtime adds significant binary size; confirm acceptable.
3. **Pairing:** QR code, short verification code, or both? Trust-on-first-use (TOFU) vs CA-based trust?
4. **Transport:** QUIC implementation choice in Rust (quinn, etc.) with Windows build compatibility to validate before committing.
5. **Git:** initialize a repo for nexus/? Where is the canonical remote?
6. **Crate layout:** approve the structure above or propose a better one with reasoning.
