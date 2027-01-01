# Architecture Decisions & Technology Evaluation

**Status:** Proposed (awaiting confirmation before Phase 2 scaffolding)  
**Target Platforms:** iOS, Android, macOS, Web (Tier-1); Linux, Windows (Tier-2)  
**Hosting Model:** Self-hosted Apple Silicon Mac mini behind Tailscale Funnel + Cloudflare R2 (zero local media storage)

---

## 1. System Goals & Hard Constraints

Telepathy is a private, multi-platform messaging and video communication system designed first for family and close-circle self-hosting, while preserving a clean Open-Core architecture ready for broader distribution and optional future monetization.

### Non-Negotiable Constraints

1. **Maximum End-to-End Encryption (E2EE):** Messages, attachments, thumbnails, and real-time audio/video must be encrypted on client devices. The backend and storage providers must act strictly as blind relays and encrypted blob stores.
2. **100% Offline-First:** The encrypted local database on each client is the single source of truth for the UI. Composing, browsing history, searching, and queuing media must work without connectivity and synchronize automatically upon reconnection.
3. **Instant Async Video & High-Performance Real-Time Media:** In-chat videos must begin playing immediately with scrubbing/seeking without waiting for full downloads; 1:1 and group calls must be low-latency and end-to-end encrypted.
4. **Zero Open Router Ports & Zero End-User VPN:** The backend runs on an always-on Apple Silicon Mac mini exposed strictly via Tailscale Funnel. End users connect over standard HTTPS/WSS without installing Tailscale.
5. **Zero Media Storage on Mac mini:** Encrypted media blobs must never be written to the host disk or proxied through the backend. Clients upload and download directly to/from Cloudflare R2 using short-lived presigned URLs.
6. **Public Repository Hygiene & Open-Core Readiness:** Zero secrets, private IPs, or personal domains in Git; clean tier/entitlement abstraction unrestricted on private instances; store-compliant donation UI gated by platform flags.

---

## 2. ADR-001: Cross-Platform Frontend & Native Integration

### Options Evaluated

| Dimension | Expo Exact (`Contract` + `app.rs` + Native Modules) | React Native (Expo SDK + New Arch + Nitro Modules) | Flutter + `flutter_rust_bridge` | Tauri v2 (Web UI + Rust Core) |
| :--- | :--- | :--- | :--- | :--- |
| **Rendering Layer** | Native platform controls (UIKit, AppKit, Android native, ~20 KB DOM on Web) | Native platform views via Fabric + Hermes JS runtime | Custom Skia/Impeller canvas across all platforms | Native system WebView (WKWebView / Android WebView) |
| **Shared Rust Core** | First-class `app.rs` compiled natively (iOS/macOS/Android/Desktop) and to WASM on Web; zero JS engine required | Requires C++/JSI/Nitro/UniFFI glue per platform + separate WASM build for Web | Mature FFI codegen (`flutter_rust_bridge`) across mobile, desktop, and Web | Native Rust IPC on mobile/desktop; separate WASM setup for pure Web |
| **Ecosystem Maturity** | **Early preview (pre-1.0)**; rapid changes on `main`; no versioned LTS or external audit yet | **High**; mature WebRTC (`@livekit/react-native`), media, and push libraries | **High**; mature mobile/desktop/web support and LiveKit/media plugins | **Medium-High** on desktop; **Medium** on mobile (WebView UX trade-offs) |
| **Desktop & Web Parity** | Web/macOS/iOS most complete; Android ready to try; **Linux & Windows are Alpha** | Strong mobile + Web; macOS/Windows desktop lag behind | Strong across all 6 targets; heavier Web bundle (CanvasKit/WasmGC) | Excellent desktop; mobile feels like WebView rather than native UIKit/AppKit |
| **Built-in Security & Primitives** | Hardware vaults (`exact_app::secrets`), streaming/background HTTP (`URLSession`/`JobScheduler`), WebSockets, `@exact/calls` (CallKit), `@exact/media`, `@exact/passkeys` | Provided via third-party/Expo SDK modules; larger JS dependency surface | Provided via pub.dev plugins; Dart adds a third language alongside Rust + Swift/Kotlin | Plugin ecosystem growing; deep iOS CallKit/AVPlayer hooks require custom Swift |
| **Verification Tooling** | Deterministic `exact check <host>`, `exact test`, `exact verify` without device | Jest/Detox/Maestro; heavier simulator setup | Strong widget/integration tests | Standard web + Cargo test suites |

### Verified Expo Exact Strengths

Direct inspection of `exact.expo.dev` documentation confirms several capabilities that align tightly with Telepathy:

- **Zero-JS-Engine Rust Client (`app.rs`):** Contract screens call `app.rs` directly; Exact compiles it to native machine code on iOS, macOS, Android, Linux, and Windows, and to WebAssembly on the Web.
- **Native Hardware Vaults (`exact_app::secrets`):** Built-in wrappers for Apple Keychain / Secure Enclave, Android Keystore (StrongBox/TEE), Linux Secret Service + TPM 2.0, and Windows Credential Manager / DPAPI + TPM 2.0.
- **Background & Streaming Transfers (`exact_app::http`):** Direct file-to-network streaming (`.body_file()`, `.save_to_file()`) and OS-managed background uploads/downloads (`URLSessionConfiguration.background` on Apple, `JobScheduler` on Android), ideal for direct Cloudflare R2 transfers.
- **Native Media & Call Primitives:** `@exact/media` handles camera/video/audio recording and live waveform metering; `@exact/calls` wires iOS PushKit + CallKit; `@exact/passkeys` supports PRF secret derivation; `exact module new` scaffolds app-owned Swift, Kotlin, Rust, and Web views/providers.

### Verified Expo Exact Limitations & Required Mitigations

1. **Pre-1.0 Stability & Audit Status:** Exact has no versioned releases or third-party security audit yet.
   - *Mitigation:* Pin an exact `expo/exact` Git commit and keep all cryptographic, storage, sync, media chunking, and entitlement logic inside a standalone, framework-agnostic `core-rust/` workspace tested via `cargo test`. Exact's `app.rs` stays a thin adapter.
2. **Built-In `collection` Is Unsuitable for Offline-First E2EE:** Exact's `collection` supports at most one collection per app, has no SQLite backend, no encryption-at-rest, no schema migrations, and is refused on Web and Windows.
   - *Mitigation:* Do not use Exact `collection`. Own local persistence entirely inside `core-rust/` (`rusqlite` + SQLCipher on native via `exact_app::files::dirs()`, encrypted OPFS on Web via `exact_app::files::private`).
3. **Desktop Linux & Windows Are Alpha:** They refuse more controls, lack OS process sandboxing, and Windows builds produce unsigned zips.
   - *Mitigation:* Target **Web, iOS, macOS, and Android as Tier-1**; maintain **Linux and Windows as Tier-2** experimental builds verified with `exact check` until Exact Desktop stabilizes.
4. **Custom Encrypted Video Streaming & WebRTC Views:** Exact's built-in `<video>` element plays standard HTTP/HTTPS URLs and local files under `app:/data/`, but cannot decrypt custom fMP4 segments on the fly or render live WebRTC tracks.
   - *Mitigation:* Build two focused app-owned native view modules (`modules/media-player` and `modules/rtc-call`) via `exact module new`, backed by Swift (`AVPlayer` + `AVAssetResourceLoaderDelegate`), Kotlin (Media3 `DataSource`), and Web (MSE / WebRTC).
5. **Exact WASM Constraints:** Rust code compiled to Web inside Exact cannot import JavaScript (`wasm-bindgen` / `js` crate features are refused), has a 256 MiB memory ceiling, and caps single non-streamed turns at 16 MiB.
   - *Mitigation:* Keep `core-rust/` free of JS/wasm-bindgen dependencies; inject randomness (`exact_app::random_bytes`) and clock (`exact_app::now_ms`) through traits; always stream media chunks.

### Decision (ADR-001)

- **Recommended Primary Choice:** **Expo Exact (`Contract` + `app.rs` + `modules/*`)** paired with a completely decoupled `core-rust/` workspace. This delivers true native UIKit/AppKit/Android UI, zero JS engine overhead, and unified Rust logic while minimizing framework lock-in.
- **Pragmatic Fallback (if immediate App Store/Play Store ecosystem maturity is prioritized over Exact's pre-1.0 native architecture):** **Flutter + `flutter_rust_bridge`** (best 6-platform parity with mature WebRTC/video plugins) or **Expo React Native + Nitro Modules** (best mobile ecosystem, weaker macOS/Desktop story).

---

## 3. ADR-002: End-to-End Encryption (E2EE) Protocol

### Options Evaluated

| Dimension | OpenMLS (`openmls` v0.10, IETF RFC 9420) | Signal Protocol (`libsignal`: PQXDH + Double Ratchet + SPQR + Sender Keys) | Matrix `vodozemac` (Olm + Megolm) |
| :--- | :--- | :--- | :--- |
| **1:1 & Group Model** | Unified: 1:1 chats are 2-user multi-device MLS groups | Pairwise Double Ratchet for 1:1; Sender Keys for groups | Pairwise Olm for key sharing; Megolm for rooms |
| **Group Update Complexity** | $\mathcal{O}(\log N)$ via TreeKEM | $\mathcal{O}(N)$ fan-out on member removal / Sender Key rotation | $\mathcal{O}(N)$ session key redistribution on removal |
| **Multi-Device Support** | First-class: every device is an independent leaf node in the tree | Requires managing $D_A \times D_B$ pairwise sessions + device sync | Explicit cross-signing + Megolm key sharing |
| **Post-Compromise Security (PCS)** | Automatic group-wide healing on every commit epoch | Strong 1:1 PCS; weaker automatic group PCS under Sender Keys | No automatic Megolm PCS without full session rotation |
| **Post-Quantum Path** | Crypto-agile ciphersuites; IETF PQ-MLS (`ML-KEM-768`) in standardization | Deployed in production (PQXDH + SPQR with `ML-KEM-768`) | Planned hybrid extensions |
| **License (Open-Core Fit)** | **MIT** (fully compatible with Open-Core / dual-licensing) | Official `libsignal` crate is **AGPL-3.0** (restricts proprietary add-ons) | **Apache-2.0** (audited Rust) |
| **WASM Support (No JS Imports)** | Supported via custom `OpenMlsProvider` injecting RNG/clock from `exact_app` | Complex FFI/WASM packaging | Clean pure-Rust WASM support |

### Decision (ADR-002)

**Adopt OpenMLS (`openmls` v0.10, IETF RFC 9420)** as the sole messaging E2EE layer for both 1:1 and group conversations.

- **Ciphersuite:** `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (fast constant-time software execution across ARM64 mobile, Apple Silicon, and WASM; structured behind a versioned envelope for future hybrid PQ-MLS upgrades).
- **Commit Serialization:** MLS requires strict linear ordering of epoch `Commit` messages. Because the Delivery Service runs on a single PostgreSQL instance on the Mac mini, enforcing atomic monotonic epochs (`epoch = expected_epoch + 1` inside a row-locked transaction) is simple, deterministic, and race-free.
- **Custom Provider Architecture:** Implement `TelepathyMlsProvider` over `openmls_traits`:
  - `OpenMlsCrypto`: pure Rust (`chacha20poly1305`, `ed25519-dalek`, `x25519-dalek`, `hkdf`, `sha2`).
  - `OpenMlsRand`: delegates to OS CSPRNG on native and `exact_app::random_bytes()` on Exact/WASM (zero JS imports).
  - `StorageProvider`: persists MLS trees, epochs, and KeyPackages inside our encrypted `LocalStore` (SQLCipher on native, encrypted OPFS on Web).
- **Identity Verification:** Expose human-verifiable Safety Numbers (SHA-256 fingerprint of sorted identity public keys / MLS group authenticator) and QR comparison in thread details.

---

## 4. ADR-003: Asynchronous Instant Video & Encrypted Media Pipeline

### Options Evaluated

| Approach | Playback Startup | Seeking / Scrubbing | R2 Operations & Cost | Client Complexity | Cryptographic Strength |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Single-Object Indexed fMP4 + Per-Segment XChaCha20-Poly1305 (Recommended)** | **<300 ms** (fetch init + seg 0 via HTTP `Range`) | **Instant** (O(1) offset lookup + `Range` GET) | **Minimal** (1 PUT/MPU + 1 presigned GET URL per video; $0 egress) | Medium (fMP4 mux/demux + native `DataSource`/`ResourceLoader`/MSE) | **High** (per-segment AEAD + AAD binding order/object ID) |
| **Multi-Object fMP4 Segments on R2** | <300 ms | Instant | **High** (N Class A PUTs + N presigned URLs + complex orphan cleanup) | Medium | High |
| **Whole-File AES-256-CTR + HMAC (Signal model)** | Slow for large videos (cannot verify MAC before full download unless chunked) | Poor without separate chunk MAC index | Minimal | Low | High (once verified) |
| **Standard HLS AES-128 / MoQ for Async VOD** | Good | Good | Medium; MoQ overkill for static R2 blobs and limited Safari WebTransport | High | Weak (HLS AES-128 CBC is unauthenticated) |

### Decision (ADR-003)

**Adopt Single-Object Indexed Encrypted fMP4 (CMAF) stored directly in Cloudflare R2.**

1. **Capture & Compression:** Hardware-accelerated H.264 (Baseline/High profile for universal Web/iOS/Android decode; optional HEVC toggle later) + AAC audio -> fragmented MP4 (`ftyp+moov` initialization segment followed by 2-second keyframe-aligned `moof+mdat` segments).
2. **Per-Segment Authenticated Encryption:**
   - Generate a random 32-byte `media_key` and random 16-byte `object_id` per video.
   - Derive per-segment key and 24-byte nonce deterministically via `HKDF-SHA256(media_key, info = "telepathy-fmp4-v1" || object_id || segment_index_u32_be)`.
   - Encrypt each segment with **XChaCha20-Poly1305**, setting Additional Authenticated Data (AAD) to `object_id || segment_index || total_segments || segment_kind` (`init` or `media`). This prevents segment swapping, truncation, or cross-object splicing.
3. **Single R2 Object Layout:**
   - Concatenate `[Enc(init) | Enc(seg_0) | Enc(seg_1) | ...]` into a single opaque R2 key `blobs/<ulid>`.
   - Store the compact segment byte-offset table, `media_key`, `object_id`, SHA-256 digest, duration, dimensions, and an inline encrypted BlurHash/WebP micro-thumbnail (<16 KB) inside the E2EE MLS message payload.
   - Upload directly from client to R2 via a short-lived presigned `PUT` URL (or S3 Multipart Upload for objects >50 MiB; R2 supports up to 5 GiB single-part / 4.995 TiB multipart).
   - **Zero bytes touch Mac mini disk or Tailscale Funnel bandwidth.**
4. **On-the-Fly Decrypted Playback (No Plaintext Disk Writes):**
   - **iOS / macOS:** Custom `AVAssetResourceLoaderDelegate` inside `modules/media-player` translating `AVPlayer` byte ranges into encrypted segment `Range` fetches, decrypting in Rust/memory, and streaming decrypted fMP4 bytes directly to hardware `AVPlayer`.
   - **Android:** Custom Media3 `DataSource.Factory` inside `modules/media-player` pulling encrypted ranges from R2 (with optional encrypted disk cache), decrypting in memory, and feeding hardware Media3/ExoPlayer.
   - **Web:** Fetch encrypted ranges via CORS-enabled R2 presigned GET -> decrypt in `app.rs` WASM -> append to browser `MediaSource` (`MSE` `SourceBuffer`).
   - **Voice Notes:** Same pipeline using Opus-in-Ogg/MP4 single-segment encrypted blobs plus precomputed 32-bar waveform peaks embedded in the MLS message for instant waveform rendering offline.

---

## 5. ADR-004: Real-Time Calls & Live Video (WebRTC + SFrame)

### Critical Infrastructure Finding: Tailscale Funnel Cannot Carry WebRTC Media

Research and official Tailscale documentation confirm two hard limits of **Tailscale Funnel**:

1. **No Public Inbound UDP:** Funnel exposes only TCP/HTTPS traffic on ports `443`, `8443`, and `10000`. WebRTC ICE/DTLS/SRTP media requires UDP (or TURN over UDP/TCP/TLS).
2. **Undocumented Relay Bandwidth Caps:** Tailscale explicitly positions Funnel as *"a funnel, not a hose"* with throttled relay bandwidth unsuitable for continuous real-time video streams or an SFU.

Consequently, **hosting a LiveKit SFU or Coturn media relay behind Tailscale Funnel on the Mac mini is not viable.** The signaling/control plane MUST be decoupled from the real-time media plane.

### Options Evaluated (Zero Open Ports on Mac mini, Zero VPN for Users)

| Dimension | Cloudflare Realtime (TURN + SFU) + SFrame **(Recommended Default)** | LiveKit Cloud (Managed SFU + Native SFrame SDKs) | Self-Hosted LiveKit + Coturn on Small VPS (~€4–5/mo) |
| :--- | :--- | :--- | :--- |
| **Free Tier & Pricing** | **1,000 GB/month FREE** shared across SFU + TURN; `$0.05/GB` overage; `stun.cloudflare.com` free unlimited | ~50 GB/month free (Build tier); higher overage rates | Fixed ~€4–5/mo VPS + 20 TB bandwidth |
| **Network & Latency** | 335+ city global Anycast edge + Cloudflare backbone | Global edge mesh | Single-region unless multi-VPS deployed |
| **E2EE SFrame Support** | Transparent blind SFU/TURN relay; client applies SFrame before SRTP | Built-in `FrameCryptor` / SFrame across official LiveKit SDKs | Full SFrame support via LiveKit SDKs |
| **Operational Overhead** | **Zero servers to patch**; unified Cloudflare account alongside R2 | Zero servers to patch; separate vendor account | Must maintain VPS OS, firewall, TLS certs, Coturn, LiveKit |
| **Vendor Lock-in** | Low (standard WebRTC SDP/WHIP/TURN APIs behind abstraction) | Very low (Apache-2.0 LiveKit server can be self-hosted later) | None |

### Decision (ADR-004)

**Decouple signaling from media and adopt an abstract `RtcTransportProvider` with Cloudflare Realtime (TURN + SFU) as the default provider and LiveKit as a drop-in alternative.**

- **Signaling & Authorization (Mac mini via Tailscale Funnel):** Lightweight JSON/WebSocket signaling (`/v1/ws` and `/v1/rtc/credentials`), call invitations, and ephemeral TURN/SFU session token minting stay on the Axum backend (negligible bandwidth, pure HTTPS/WSS).
- **1:1 Calls:** Direct P2P WebRTC using free `stun.cloudflare.com:3478`, falling back seamlessly to **Cloudflare Realtime TURN** (UDP `3478`/`443`, TCP/TLS `443`/`5349`) for strict symmetric NATs.
- **Group Calls & Live Video:** **Cloudflare Realtime SFU** (or **LiveKit Cloud / Self-Hosted** when `RTC_PROVIDER=livekit`).
- **SFrame E2EE Key Derivation:** Derive per-participant SFrame media keys directly from the active conversation's OpenMLS epoch exporter:
  ```text
  sframe_base_key = mls_group.export_secret("telepathy-sframe-v1", call_id, 32)
  ```
  Keys ratchet automatically on participant join/leave (new MLS epoch commit). Neither Cloudflare Realtime nor LiveKit can ever decrypt audio or video frames.
- **Native Call UX:** Wire `@exact/calls` (PushKit + CallKit) on iOS and ConnectionService + high-priority zero-content FCM wakeup on Android so calls ring reliably when the app is terminated.

---

## 6. ADR-005: Offline-First Storage, Backend Stack & Hosting

### Client Local Storage (Single Source of Truth)

| Target | Storage Engine | Encryption-at-Rest | Key Custody |
| :--- | :--- | :--- | :--- |
| **iOS / macOS** | `rusqlite` v0.44 (`bundled-sqlcipher-vendored-openssl`) + WAL + FTS5 | SQLCipher AES-256-CBC + HMAC-SHA512 per page | 256-bit random key in Apple Keychain (`AfterFirstUnlockThisDeviceOnly`) via `exact_app::secrets` |
| **Android** | `rusqlite` v0.44 (`bundled-sqlcipher-vendored-openssl`) + WAL + FTS5 | SQLCipher AES-256-CBC + HMAC-SHA512 per page | 256-bit random key wrapped by Android Keystore (StrongBox/TEE) via `exact_app::secrets` |
| **Linux / Windows** | `rusqlite` v0.44 (`bundled-sqlcipher-vendored-openssl`) + WAL + FTS5 | SQLCipher AES-256-CBC + HMAC-SHA512 per page | Secret Service / Windows DPAPI + TPM 2.0 via `exact_app::secrets` |
| **Web (`wasm32`)** | `OpfsEncryptedStore` over `exact_app::files::private` (Origin Private File System) | Page/log-level XChaCha20-Poly1305 inside `core-rust` WASM | Passkey PRF (`@exact/passkeys`) or Argon2id session unlock held in WASM memory only (never plaintext `localStorage`) |

#### Resilient Outbox/Inbox Sync Engine

- Every outgoing message receives a client-generated **UUIDv7** idempotency key and is written atomically to the encrypted local database (`messages` + `outbox_queue`) before any network call.
- The UI renders strictly from `LocalStore` streams (`Sending -> Sent -> Delivered -> Read` / `Queued Offline`).
- On reconnect, the sync worker drains `outbox_queue` with exponential backoff and replays server inbox events strictly after `last_acked_seq`, guaranteeing zero lost or duplicate messages across crashes, airplane mode, or flaky mobile links.

### Backend Stack on Apple Silicon Mac mini

| Component | Choice | Alternatives Considered | Rationale |
| :--- | :--- | :--- | :--- |
| **API & Signaling Server** | **Rust Axum v0.8.9 + Tokio + SQLx** | Go Fiber/Chi, Node/Bun Fastify | Shares exact protocol/schema/crypto types with `core-rust/`; minimal RAM/CPU footprint on Apple Silicon; predictable tail latency |
| **Primary Database** | **PostgreSQL 17 (ARM64 Docker)** | Embedded SQLite WAL | True MVCC concurrent writes, atomic row-level locks for MLS epoch ordering, `JSONB`, clean backup/restore via `pg_dump` |
| **Ephemeral Pub/Sub & Cache** | **Valkey 8 (ARM64 Docker)** | Redis 7/8, Postgres `LISTEN/NOTIFY` | 100% BSD-3-Clause open-source drop-in Redis replacement (no RSALv2/SSPL license conflict for Open-Core); fast presence, typing, rate limiting, WS fan-out |
| **Public Ingress** | **Tailscale Funnel (HTTPS 443 -> `127.0.0.1:8080`)** | Cloudflare Tunnel (`cloudflared`), Router Port Forward | Explicitly matches zero-port / zero-VPN constraint; native macOS daemon; automatic TLS certificates |
| **Media Object Storage** | **Cloudflare R2 (S3 SigV4 Presigned URLs)** | Backblaze B2, MinIO on Mac mini | `$0` egress, ~$0.0185/GB-mo storage (10 GB free/mo), 100 Gbps throughput, zero Mac mini disk I/O, CORS support for Web |

*Note on Backend Host Storage:* PostgreSQL stores only user accounts, public KeyPackages, MLS group epoch metadata, temporary encrypted message envelopes (pruned once acknowledged by all recipient devices or upon TTL expiry), and R2 object metadata pointers. No media payloads ever touch the Mac mini filesystem.

---

## 7. ADR-006: Open-Core Monetization, Entitlements & Store Compliance

### Entitlements System

- **Tiers:** `Community` (Free), `Supporter`, `Pro`, `Team`.
- **Typed Capabilities:** `max_attachment_mb`, `max_group_members`, `max_video_bitrate_kbps`, `max_linked_devices`, `supporter_badge`, `cloud_history_days`.
- **Offline Verification:** Server signs a compact `EntitlementToken` (payload + expiry + Ed25519 signature) cached in `LocalStore`. Clients verify signatures offline using the embedded/configured public key.
- **Private Instance Mode:** Setting `TELEPATHY_INSTANCE_MODE=private_unrestricted` (default in `.env.example`) instructs the server to issue unrestricted capabilities to all authenticated accounts with zero banners, limits, or paywalls.

### Store Compliance for Donations (`ENABLE_EXTERNAL_DONATIONS`)

Review of 2025–2026 **Apple App Store Guideline 3.1.1** and **Google Play External Offers / External Content Links** rules confirms that while external payment/donation links have opened under strict court/DMA conditions in the US and EEA, global anti-steering rules, mandatory disclosure screens, enrollment programs, and reporting/service fees still apply across storefronts.

- **Design:** Settings includes an understated, optional **"Support the project" / "Sostieni il progetto"** card (with optional symbolic Supporter badge when active).
- **Platform Gating:** External donation links (GitHub Sponsors / web checkout) are strictly controlled by `ENABLE_EXTERNAL_DONATIONS`:
  - `true` on **Web**, **macOS Direct**, **Linux**, and **Windows**.
  - `false` by default on **App Store (iOS)** and **Google Play (Android)** release profiles until native IAP (StoreKit 2 / Play Billing) or regional external-link entitlements are explicitly enabled.

### Proposed Open-Core Licensing (Confirmation Needed)

1. **Option A (Recommended Open-Core):** `core-rust/` under **Apache-2.0 / MIT** (clean library reuse), `server-rust/` and `app-exact/` under **AGPL-3.0-or-later** (prevents closed-source hosted clones while enabling commercial dual-licensing later).
2. **Option B (Permissive):** **MIT** or **Apache-2.0** across the entire monorepo.
3. **Option C (Uniform Copyleft):** **AGPL-3.0-or-later** across the entire monorepo.

---

## 8. Local Environment Audit (Apple Silicon macOS)

Checked on current development host (`arm64`, macOS 27.3):

| Tool | Status | Notes |
| :--- | :--- | :--- |
| `git` & `gh` | Installed | Authenticated as `palexis246`; Git author verified (`Piero Tupone`) |
| `node` / `npm` | Installed | `v26.15.1` |
| `docker` | Installed | Ready for ARM64 PostgreSQL 17 + Valkey 8 |
| `tailscale` | Installed | `v1.106.7` |
| `xcodebuild` / `java` | Installed | Command Line Tools present; verify full Xcode selection before iOS Simulator builds |
| `rustup` / `rustc` / `cargo` | **Missing** | Needed in Phase 2 (+ targets `aarch64-apple-ios-sim`, `aarch64-linux-android`, `wasm32-unknown-unknown`) |
| `bun` | **Missing** | Required by `expo/exact` build toolchain |
| `exact` CLI | **Missing** | Built from pinned `github.com/expo/exact` checkout in Phase 2 |

---

## 9. Decisions Required Before Proceeding to Phase 2

1. **Frontend Confirmation (ADR-001):** Confirm **Expo Exact (`Contract` + `app.rs` + app-owned modules)** with Web/iOS/macOS/Android as Tier-1 and Linux/Windows as Tier-2 experimental (or switch to Flutter + FRB / Expo RN + Nitro).
2. **Real-Time Media Plane Confirmation (ADR-004):** Confirm **Cloudflare Realtime (TURN + SFU)** as default zero-port media plane (1,000 GB/month free, SFrame E2EE) with `LiveKit` kept behind the `RtcTransportProvider` abstraction.
3. **Open-Core License (ADR-006):** Choose Option A (Apache-2.0 `core-rust` + AGPL-3.0 app/server), Option B (MIT/Apache-2.0 all), or Option C (AGPL-3.0 all).
4. **Local Toolchain Installation:** Confirm installation of missing local tools (`rustup`/Rust targets, `bun`, and `expo/exact` CLI) for Phase 2.
5. **Irreversible Remote Git Reset (Phase 0 Finalization):** Confirm executing the force-push and remote cleanup on `https://github.com/palexis246/Telepathy` (`git push -f origin main`, `git push origin --delete develop`, and updating the GitHub repository description).
