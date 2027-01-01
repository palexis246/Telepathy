# Telepathy

[![Architecture](https://img.shields.io/badge/architecture-offline--first%20%7C%20E2EE-0f766e.svg)](docs/ARCHITECTURE_DECISIONS.md)
[![Crypto](https://img.shields.io/badge/E2EE-MLS%20RFC%209420%20%2B%20SFrame-1d4ed8.svg)](docs/ARCHITECTURE_DECISIONS.md)
[![Core](https://img.shields.io/badge/core-Rust%20%2F%20WASM-ea580c.svg)](docs/ARCHITECTURE_DECISIONS.md)
[![Storage](https://img.shields.io/badge/media-Cloudflare%20R2%20Zero--Egress-f97316.svg)](docs/ARCHITECTURE_DECISIONS.md)
[![Sponsor](https://img.shields.io/badge/sponsor-GitHub%20Sponsors-ea4aaa.svg?logo=githubsponsors)](https://github.com/sponsors/palexis246)

Private, offline-first, end-to-end encrypted messaging and high-performance video communication platform designed for personal, family, and self-hosted deployments across iOS, Android, macOS, Web, and Desktop.

## Key Capabilities

- **True End-to-End Encryption (E2EE):** Built around Messaging Layer Security (MLS, IETF RFC 9420) for multi-device 1:1 and group messaging with logarithmic TreeKEM key updates, forward secrecy, and post-compromise security.
- **100% Offline-First Local State:** Every message, thread, and synchronization queue lives in an encrypted local store (SQLCipher on native devices backed by OS hardware keychains; encrypted OPFS on Web) as the single source of truth for the UI.
- **Instant Encrypted Video Pipeline:** Hardware-compressed fragmented MP4 (fMP4) encrypted per segment with authenticated encryption (XChaCha20-Poly1305) and streamed directly from Cloudflare R2 via short-lived presigned URLs for immediate playback and seeking without touching backend disk storage.
- **E2EE Real-Time Calls & Live Video:** Low-latency WebRTC audio/video protected at the frame layer with SFrame keys derived from MLS epochs, decoupled from the signaling server so self-hosted backends need zero open router ports.
- **Self-Hosted Zero-Port Backend:** Lightweight Rust (Axum) API and MLS Delivery Service designed to run on an always-on Apple Silicon Mac mini behind Tailscale Funnel, paired with PostgreSQL, Valkey, and zero-egress Cloudflare R2 storage.
- **Open-Core Entitlements Ready:** Clean server-signed tier and capability abstraction (`Community`, `Supporter`, `Pro`, `Team`), defaulting to unrestricted access on private instances.

## Planned Repository Layout

```text
.
├── core-rust/     # Shared Rust core (MLS E2EE, SQLCipher/OPFS storage, outbox sync, media crypto, entitlements)
├── app-exact/     # Cross-platform client (Contract UI, app.rs bridge, app-owned native modules)
├── server-rust/   # Axum backend (auth, WebSocket sync, MLS Delivery Service, R2 presigning, RTC signaling)
├── infra/         # Apple Silicon Docker Compose (PostgreSQL, Valkey) and Tailscale Funnel / R2 deployment guides
└── docs/          # Architecture decision records and operational runbooks
```

## Documentation

- [Architecture Decisions & Technology Evaluation](docs/ARCHITECTURE_DECISIONS.md)
- Configuration template: [`.env.example`](.env.example)

## Security & Secret Hygiene

This repository is public. Never commit `.env` files, private keys, signing certificates, local databases, Tailscale private addresses, or cloud credentials. All runtime configuration is injected via environment variables documented in [`.env.example`](.env.example).

## Support & Sponsorship

Telepathy is developed in the open with a focus on privacy, self-hosting simplicity, and native performance. Private and personal instances run without paywalls or feature nags.

If you find this project useful and want to support ongoing development, infrastructure testing, and cross-platform maintenance:

- **GitHub Sponsors:** [github.com/sponsors/palexis246](https://github.com/sponsors/palexis246)
- **Spread the word:** Star the repository, open issues with reproducible diagnostics, or contribute pull requests.

> Support links inside mobile store builds are controlled by a platform feature flag (`ENABLE_EXTERNAL_DONATIONS`) to ensure full compliance with App Store and Google Play policies.
