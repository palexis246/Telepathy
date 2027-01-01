# Telepathy V2 — Product, UX & Native Engineering Blueprint

## 1. Objectives & Platform Verdict

Telepathy V2 elevates the client from a functional MVP to a consumer-grade private messenger rivaling Telegram and Signal on UX fluidity, media fidelity, onboarding simplicity, and zero-waste resource efficiency, while preserving 100% end-to-end encryption (OpenMLS + XChaCha20-Poly1305 + SFrame), zero server media storage (Cloudflare R2 direct presigned streaming), and strict public-repository hygiene.

A technical audit of **Expo Exact 3 (`0.1.0`)** confirms full native coverage for every V2 requirement without changing frontend frameworks:

| Capability | Verified Exact 3 Mechanism |
|---|---|
| Magic Link + QR Invite + Biometrics | `protocol_handlers` (`telepathy://join`), `@exact/barcode-scanner`, `@exact/local-auth`, `@exact/passkeys` |
| App Icon, Launch Screen & Dual Install | `icons` (`1024x1024` maskable/any), `@exact/app-icon`, `background_color` + `color_scheme_dark`, `variants.staging` |
| Real Photo/Video/File/Voice Media | `@exact/photos` (`pickMedia`), `@exact/media` (`audioLevel`, `playbackLevel`, video+audio capture), `documents` module, `@exact/clipboard` (`readImage`) |
| Telegram Interactions & Motion | Swipe-to-reply, long-press action sheets, drag/spring physics, multi-touch pinch-zoom, bubble tails, SVG waveforms, haptics |
| Zero-Knowledge Push Notifications | `@exact/notifications` (`requestNotificationPermission`, `subscribePush`, `pushEvents`, `scheduleLocal`, `notificationclick`, `host.android.notificationChannels`, `host.android.notificationIcon`) + FCM data-only wake-up relay |
| Network Efficiency & Key Safety | `@exact/device` (`networkChanges`), `host.android.backupExcludes` (keep vault/device keys out of cloud backup) |

## 2. Visual Direction — Telegram X / Signal Modern

- **Palette**: Crisp light (`#FFFFFF` / `#EEF2F7`) and deep slate-dark (`#0B1018` / `#111824`) surfaces with emerald-teal primary accents (`#0F766E` / `#14B8A6`) and semantic states (`success`, `warning`, `danger`).
- **Brand Assets**: Bespoke vector-derived `1024x1024` adaptive launcher icon (`assets/icon.png` + maskable variant), monochrome white notification icon (`assets/notification-icon.png`), and selectable alternate icons via `@exact/app-icon`.
- **Animated Launch Splashscreen**: Native launch background matching dark/light scheme seamlessly handing off to an animated in-app splash transition (logo scale/pulse fade-out in <=450ms, skipped cleanly under `prefersReducedMotion`).
- **Feedback Discipline**: Every asynchronous action MUST expose explicit states — skeleton shimmer during cold hydration/thread switch/media decryption, inline `waiting` progress indicator, tactile `success` confirmation, and actionable `error` recovery (zero silent failures).
- **Side-by-Side Staging Variant**: Configure `variants.staging` in `app-exact/app.json` (`idSuffix: ".staging"`, `name: "Telepathy Staging"`) so testing builds install alongside Production on the same Android/iOS device with isolated encrypted storage and Keystore/Keychain namespaces.

## 3. Parallel Workstream Breakdown & Strict File Ownership

To avoid merge conflicts across concurrent branches, each workstream owns strictly disjoint paths and integrates in Wave 2.

### Workstream A — Native Media, Zero-Knowledge Push & Smart Permissions (`v2-native-media-push`)
- **Owned Paths**:
  - `app-exact/modules/permissions/` (new)
  - `app-exact/modules/push-notifications/` (new, wrapping `@exact/notifications` + FCM token registration)
  - `app-exact/modules/media-capture/` (new, bridging `@exact/photos`, `@exact/media`, `documents`, hardware compression, chunking hooks)
  - `app-exact/modules/media-player/` (upgrade real playback speed `1x/1.5x/2x`, real `playbackLevel` waveform)
  - `app-exact/modules/haptics/` (new cross-host tactile feedback)
  - `server-rust/src/push.rs` (FCM HTTP v1 data-only zero-content wake-up dispatcher; graceful no-op if `FCM_PROJECT_ID` / credentials are unset)
- **Requirements**:
  1. **Smart Just-In-Time Permissions**: Never prompt all permissions on first launch. Request camera, microphone, photos/media, files, and notifications only when the user triggers the corresponding feature, with a clear rationale sheet beforehand and a 1-tap "Apri Impostazioni" recovery path if permanently denied.
  2. **Real Media Attachments**: Pick real photos/videos from gallery (`@exact/photos::pickMedia`), capture from camera (`@exact/media`), pick arbitrary documents/PDFs (`documents`), record real voice notes with live `audioLevel` peaks + slide-to-cancel + lock mode, encrypt client-side (XChaCha20-Poly1305) and stream directly to R2 presigned URLs with real upload progress.
  3. **Zero-Knowledge FCM Wake-Up**: Register device FCM token via `POST /v1/devices/push-token`. On new ciphertext envelope in `server-rust/src/routes.rs::submit_message`, trigger a background data-only FCM ping (`{"type":"wake","thread_id":"..."}`, zero message text, zero sender plaintext). Client handles `pushEvents`, pulls & decrypts locally, and renders a local notification (`scheduleLocal`) with `tapUrl` opening that exact thread.
  4. **Android Security Manifest**: Declare `host.android.backupExcludes` excluding encrypted vault files and device secret metadata from Android Auto Backup; declare `host.android.notificationChannels` (`messages`, `calls`) and `host.android.notificationIcon`.

### Workstream B — Revolutionary Access, QR/Magic Invites & Biometric Lock (`v2-auth-onboarding`)
- **Owned Paths**:
  - `app-exact/onboarding.contract` (new dedicated onboarding & lock screen UI)
  - `server-rust/migrations/0002_magic_invites.sql` (new `invite_tokens` table with hash, creator, max_uses, expires_at_ms, revoked)
  - `server-rust/src/invites.rs` (new invite mint/validate/consume service)
  - Minimal route hooks in `server-rust/src/routes.rs` & `server-rust/src/lib.rs` (kept isolated to invite endpoints)
- **Requirements**:
  1. **Zero-Friction First Launch**: Replace buried Settings authentication with a full-screen welcome experience when unauthenticated:
     - Primary action: **Scansiona QR di invito** (`@exact/barcode-scanner`) or **Apri link di invito** (auto-captured via `protocol_handlers` `telepathy://join?s=<origin>&c=<code>`).
     - Secondary action: **Inserisci codice invito** (clean paste field; optional collapsible "Server personalizzato" for manual self-hosters).
  2. **Deep-Link Validation (Anti-SSRF)**: Strictly accept `https://` origins (or `http://127.0.0.1` in local dev only), validate URL syntax and strip credentials/paths before querying `POST /v1/invites/validate`.
  3. **10-Second Account Setup**: Once server + invite validate, prompt only for Display Name, Username, Password (or Passkey where supported), and optional **Blocco Biometrico / PIN** (`@exact/local-auth`) protecting local app unlock.
  4. **In-App Invite Sharing**: Authenticated users can open "Invita amici" to mint a single-use/expiring invite token from `POST /v1/invites`, displaying both an inline SVG QR code and a 1-tap shareable `telepathy://join?...` link.

### Workstream C — Core Performance, Pagination, Encrypted LRU Cache & Telegram Data Model (`v2-perf-cache`)
- **Owned Paths**:
  - `core-rust/crates/telepathy-protocol/src/lib.rs`
  - `core-rust/crates/telepathy-storage/src/*`
  - `core-rust/crates/telepathy-sync/src/*`
- **Requirements**:
  1. **Rich Telegram Data Model**: Extend `ChatMessage` and `ChatThread` with backward-compatible `#[serde(default)]` fields:
     - Reactions (`HashMap<String, Vec<UserId>>` / compact emoji tally), `edited_at_ms`, `deleted_tombstone`, `forwarded_from`, `pinned_message_id`, `folder` (`All`, `Direct`, `Groups`, `Archived`), `pinned_order`, `muted_until_ms`, `draft_text`, `last_read_seq`.
     - File attachment metadata (`file_name`, `file_size_bytes`, `mime_type`) alongside photo/video/voice manifests.
  2. **Cursor Pagination & Fast Cold Start**: Add `list_messages_page(thread_id, before_created_at_ms, limit)` (default page 40) and indexed unread/folder queries so large threads open in <30ms with minimal memory allocation.
  3. **Encrypted LRU Media Cache**: Implement `EncryptedMediaCache` with configurable disk/memory byte budget (default 256 MB), deterministic LRU eviction, SHA-256 deduplication, and zero plaintext media files on disk.
  4. **Zero-Waste Network Engine**: Exponential backoff with jitter (`1s -> 2s -> 4s ... max 30s`) reset immediately on `@exact/device::networkChanges` online transition; zero polling loops while offline.
  5. **Comprehensive Rust Unit Tests**: Cover schema backward compatibility, LRU eviction bounds, pagination ordering, reaction/edit/delete state transitions, and outbox backoff.

### Workstream D — Telegram-Grade Design System, Launcher Icon, Splash & Gestures (`v2-design-ux`)
- **Owned Paths**:
  - `app-exact/assets/*` (`icon.png`, `icon-maskable.png`, `icon-dark.png`, `notification-icon.png`)
  - `app-exact/motion.contract`, `app-exact/motion.windows.contract`, `app-exact/motion.linux.contract`
  - `app-exact/components.contract` (reusable UI primitives & overlays)
- **Requirements**:
  1. **Brand Assets & Animated Splash**: Production-grade emerald-teal `1024x1024` launcher icon + adaptive maskable variant + monochrome white notification icon + `SplashOverlay` animated component.
  2. **Skeletons & Unified Feedback**: `SkeletonChatList`, `SkeletonMessageFeed`, `UploadProgressPill`, `ActionToast` (`waiting`, `success`, `error` with Retry button), `PermissionRationaleModal`.
  3. **Telegram Chat Experience**:
     - Top folder tabs (`Tutte`, `Non lette`, `Gruppi`, `Archivio`), pinned-chat badges, mute indicator, draft preview (`Bozza: ...` in accent color), real unread badge counts.
     - Message bubbles with subtle SVG tails, quoted reply preview bar, inline reaction pills, "(modificato)" marker, media grid & photo/video full-screen lightbox viewer with multi-touch pinch-zoom, document attachment card with file type badge & size.
     - **Gestures**: swipe-to-reply on message rows, long-press context sheet (quick emoji reactions, Rispondi, Copia, Inoltra, Modifica, Fissa, Elimina), swipe actions on chat list rows (Archivia / Silenzia / Fissa).
     - **Voice & Video Recorder Bar**: hold-to-record button with slide-to-cancel hint, lock-to-record toggle, live waveform visualization (`audioLevel`), and `1x / 1.5x / 2x` speed switcher on voice playback.
  4. **Cross-Host Discipline**: Keep `motion.*.contract` platform-safe so `exact check` passes across all 6 hosts (`web`, `ios`, `android`, `macos`, `linux`, `windows`) with zero warnings.

## 4. Wave 2 Integration & Wave 3 Quality Gate

### Wave 2 — Single-Owner Integration
Merge Wave 1 branches sequentially onto a dedicated integration branch in strict dependency order:
1. `v2-perf-cache`
2. `v2-native-media-push`
3. `v2-auth-onboarding`
4. `v2-design-ux`

Wire all modules, onboarding routes, gestures, skeletons, media capture/upload/playback, and push wake-up inside `app-exact/app.rs`, `app-exact/app.contract`, `app-exact/app.json`, and `app-exact/app.test.contract`. Verify `cargo test` (`core-rust` + `server-rust`), `exact check` (6/6 hosts), `exact test`, and `exact build android --profile app-drop --variant staging --abis arm64-v8a`.

### Wave 3 — Exhaustive QA & Security Red-Team Gate
1. **Functional & Visual QA**: Exercise every single button, form validation, gesture, permission grant/denial flow, offline/online transition, empty/skeleton/loading/error state, media upload/download, and light/dark responsive layout (`360px`, `390px`, `1280px`) across Orca Browser and Android Emulator against Staging. Fix every defect before release.
2. **Security & Privacy Audit**: Verify strict fail-closed AEAD decryption, zero plaintext in PostgreSQL/R2/disk cache, deep-link anti-SSRF validation, biometric lock enforcement, `backupExcludes` manifest correctness, and zero tracked secrets or environment-specific strings in Git.
