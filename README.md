# NEXUS — Universal Device Connectivity Platform

NEXUS is a universal connectivity and interaction ecosystem that lets devices, operating systems, applications, and AI systems discover, communicate, collaborate, and perform authorized actions through one unified platform.

The first product module is **NEXUS AirShare**: nearby, encrypted sharing of files, folders, text, images and clipboard between devices, driven by a hand-gesture interface, starting with Windows-to-Windows on the same LAN.

## Status

**Planning only — no application code has been written.** This repository holds the product requirements, architecture, security model, protocol specification, roadmap, and testing strategy. Nothing in here is claimed to be implemented or tested.

Current milestone: **Milestone 1 — Foundation** (not started).

## Repository layout

```
nexus/
  README.md            — this file (overview + setup + status)
  AGENTS.md            — instructions for all coding agents
  docs/
    product-requirements.md
    architecture.md
    protocol-spec.md
    security-model.md
    implementation-roadmap.md
    testing-strategy.md
    implementation-status.md
```

Application code (Rust workspace + Tauri shell) will be added under `nexus/crates/` and `nexus/src-tauri/` once Milestone 1 is approved.

## Environment notes

- Development host: Android aarch64-linux-android (AntiGem / Termux). Rust 1.100.1, Node 26, pnpm 12, openssl + sqlite dev headers present.
- Target for MVP: Windows (x86_64). Windows standard library targets are known to rustc but **not installed**, and there is **no rustup or MinGW/MSVC cross-linker** in this environment. Windows binaries cannot be compiled on this host today. Core Rust crates are developed and tested on the Android host; the Tauri Windows shell is built on a Windows machine.
- Temporary files go to `/data/user/0/ai.antigem/files/usr/tmp` (never /tmp).

## Open questions (require your approval before implementation)

See `docs/architecture.md` and `docs/implementation-roadmap.md`. Key items:

1. Windows-first MVP developed on an Android host — Windows binaries can't be compiled here; build the Tauri shell on a Windows machine, or accept an Android-first proof of concept.
2. No Windows machine is available to me — two-PC LAN acceptance tests must be performed by you or on hardware you provide.
3. Gesture model: which free, small, redistributable ONNX hand-landmark model? (license check needed)
4. Pairing: QR code, short verification code, or both? TOFU vs CA trust model?
5. Whether to `git init` this project and where the canonical repo lives.

## Working principles

- Rust core, modular and UI-independent; Tauri 2 desktop shell; React + TypeScript UI; SQLite local data; Tokio; QUIC/TLS 1.3; mDNS discovery; ONNX gesture inference.
- Stable, free, open-source dependencies only. No paid APIs, no cloud account, no mandatory local LLM. Local-first.
- Secure defaults: mutual authentication, encrypted transfer, receiver approval, path validation, no silent camera/mic/file/clipboard access.
- Never claim a feature works until it is implemented and tested on real devices.
