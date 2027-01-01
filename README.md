# Telepathy

[![Architecture](https://img.shields.io/badge/architecture-offline--first%20%7C%20E2EE-0f766e.svg)](docs/ARCHITECTURE_DECISIONS.md)
[![Crypto](https://img.shields.io/badge/E2EE-MLS%20RFC%209420%20%2B%20SFrame-1d4ed8.svg)](docs/ARCHITECTURE_DECISIONS.md)
[![Core](https://img.shields.io/badge/core-Rust%20%2F%20WASM-ea580c.svg)](core-rust/Cargo.toml)
[![Storage](https://img.shields.io/badge/media-Cloudflare%20R2%20Zero--Egress-f97316.svg)](infra/DEPLOYMENT.md)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%2F%20AGPL--3.0-475569.svg)](LICENSE)
[![Sponsor](https://img.shields.io/badge/sponsor-GitHub%20Sponsors-ea4aaa.svg?logo=githubsponsors)](https://github.com/sponsors/palexis246)

Private, offline-first, end-to-end encrypted messaging and high-performance video communication platform designed for personal, family, and self-hosted deployments across iOS, Android, macOS, Web, and Desktop.

## Key Capabilities

- **True End-to-End Encryption (E2EE):** Built around Messaging Layer Security (OpenMLS, IETF RFC 9420) for multi-device 1:1 and group messaging with logarithmic TreeKEM key updates, forward secrecy, post-compromise security, and 60-digit Safety Numbers.
- **100% Offline-First Local State:** Every message, thread, full-text search index, and outbox queue lives in an encrypted local vault (`SQLCipher` with OS Keychain/Keystore custody on native targets; `XChaCha20-Poly1305` encrypted OPFS on Web) as the single source of truth for the UI.
- **Instant Encrypted Video Pipeline:** Fragmented MP4 (CMAF) split into `init` + media segments, encrypted independently per segment with `XChaCha20-Poly1305` (AAD-bound to object ID and segment order), stored as a single S3-compatible object (Cloudflare R2 default) via short-lived SigV4 presigned URLs for sub-300 ms startup and instant `Range` seeking with zero backend host disk usage.
- **E2EE Real-Time Calls & Live Video:** Decoupled WebRTC media plane (Cloudflare Realtime Anycast SFU/TURN default, LiveKit drop-in alternative) protected with SFrame keys exported directly from OpenMLS group epochs.
- **Zero-Port Self-Hosted Backend:** Lightweight Rust (`Axum`) API, one-time-ticket WebSocket hub, Argon2id authentication, and MLS Delivery Service built for any always-on ARM64/Linux self-hosted node behind an HTTPS reverse tunnel (zero open router ports, zero end-user VPN), backed by PostgreSQL 17 and Valkey 8.
- **Open-Core Ready:** Server-signed Ed25519 Tier/Entitlements (`Community`, `Supporter`, `Pro`, `Team`) defaulting to `private_unrestricted` mode with zero paywalls on private instances.

## Repository Layout

```text
.
├── core-rust/          # Apache-2.0 shared Rust/WASM core workspace
│   └── crates/
│       ├── telepathy-protocol/      # Canonical wire DTOs & domain types
│       ├── telepathy-entitlements/  # Open-Core tiers, Ed25519 offline tokens, platform flags
│       ├── telepathy-crypto/        # OpenMLS RFC 9420, SFrame E2EE, encrypted fMP4/voice pipeline
│       ├── telepathy-storage/       # SQLCipher (FTS5/WAL) + portable XChaCha20 OPFS/file vault
│       ├── telepathy-sync/          # Offline-first outbox/inbox engine with exponential backoff
│       └── telepathy-core/          # Unified cross-platform client facade
├── server-rust/        # AGPL-3.0 Axum backend (MLS DS, R2 SigV4 presigner, RTC signaling, WS hub)
├── app-exact/          # AGPL-3.0 Expo Exact client (Contract UI, app.rs bridge, app-owned native modules)
│   └── modules/
│       ├── media-player/            # Encrypted fMP4 playback providers (Swift, Kotlin, Web MSE, Rust)
│       └── rtc-call/                # WebRTC + SFrame call providers (Swift, Kotlin, Web, Rust)
├── infra/              # Self-hosted Docker Compose (PostgreSQL 17 + Valkey 8), tunnel & object-storage scripts
└── docs/               # Architecture Decision Records
```

## Quickstart & Verification

### 1. Core Library (Native + WASM)

```sh
cargo test --manifest-path core-rust/Cargo.toml --workspace
cargo check --manifest-path core-rust/Cargo.toml -p telepathy-core --no-default-features --features wasm --target wasm32-unknown-unknown
```

### 2. Backend Server (Axum + PostgreSQL + Valkey + R2 + Tailscale Funnel)

```sh
cp .env.example .env
chmod 600 .env
cargo test --manifest-path server-rust/Cargo.toml
docker compose --env-file .env -f infra/docker-compose.yml up -d
```

See [infra/DEPLOYMENT.md](infra/DEPLOYMENT.md) for full self-hosted node, HTTPS tunnel, and object storage setup instructions.

### 3. Cross-Platform Client (Expo Exact)

```sh
cd app-exact
exact check web && exact check ios && exact check macos && exact check android && exact check linux && exact check windows
exact test
exact dev web --release
```

> Use `--release` for local Web preview so the compiled WebAssembly module (~650 KB) stays well below Chromium's 8 MB synchronous instantiation limit on the main thread.

## Security & Secret Hygiene

This repository is public. Never commit `.env` files, signing keys, certificates, local encrypted databases, private network addresses, or cloud credentials. All runtime settings are injected strictly via environment variables documented in [`.env.example`](.env.example). See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability disclosure policy.

## Licensing

Telepathy uses a hybrid Open-Core model (see [LICENSE](LICENSE)):

- `core-rust/` — **Apache License 2.0**
- `server-rust/`, `app-exact/`, and `infra/` — **GNU AGPL-3.0-or-later**

## Support & Sponsorship

Telepathy is developed in the open with a focus on privacy, self-hosting simplicity, and native speed. Personal and family instances operate without restrictions or paywalls.

If you want to support ongoing cross-platform engineering and maintenance:

- **GitHub Sponsors:** [github.com/sponsors/palexis246](https://github.com/sponsors/palexis246)
- **Contribute:** Star the repository, report reproducible bugs, or submit pull requests.

> External support links in mobile builds are controlled by the `ENABLE_EXTERNAL_DONATIONS` platform feature flag (enabled on Web/Desktop Direct, disabled by default on App Store / Google Play builds).
