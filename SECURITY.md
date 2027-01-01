# Security Policy & Threat Model

## Reporting a Vulnerability

Do not open public GitHub issues for suspected security vulnerabilities.

Report vulnerabilities privately using GitHub Security Advisories on this repository. Include reproduction steps, affected component (`core-rust`, `server-rust`, or `app-exact`), and minimal proof-of-concept details.

## Security Architecture & Invariants

Telepathy enforces defense-in-depth across client storage, wire encryption, signaling, and media delivery:

1. **End-to-End Encryption (Fail-Closed):**
   - Group and direct messages use Messaging Layer Security (OpenMLS, RFC 9420) and authenticated AEAD envelopes (`XChaCha20-Poly1305`) bound to thread ID, epoch, and message ID via associated data (AAD).
   - Clients operate strictly **fail-closed**: envelopes whose AEAD authentication tag fails are dropped and never rendered as unauthenticated fallback plaintext.
   - No static cryptographic seeds or deterministic production keys exist in the repository; all device, group, and media keys are derived from platform CSPRNGs and hardware-backed secret stores.

2. **Encrypted Local-First Storage:**
   - Native desktop hosts use SQLCipher (AES-256-CBC + HMAC-SHA512) with master keys stored in the OS Keychain/Keystore.
   - Mobile and Web hosts store sealed `XChaCha20-Poly1305` vaults in private OS/OPFS storage with zero plaintext in `localStorage` or unencrypted caches.

3. **Zero Server-Side Media Exposure:**
   - Video and voice blobs are segmented (CMAF fMP4) and encrypted per segment on the client prior to upload.
   - Clients transfer ciphertext directly to S3-compatible object storage using short-lived SigV4 presigned URLs; the backend host never writes or proxies media bytes.

4. **Signaling & Transport Hardening (`server-rust`):**
   - Passwords are hashed with **Argon2id** (OWASP memory-hard parameters) with constant-time verification and anti-enumeration dummy checks on unknown usernames.
   - Invite codes are verified in constant time over SHA-256 digests (`subtle`).
   - Bearer JWT verification strictly pins `HS256` headers (rejecting `alg: none` and header substitution).
   - WebSocket connections authenticate exclusively via single-use, 30-second opaque tickets (`POST /v1/ws/ticket`) so bearer tokens never appear in query strings or proxy logs.
   - Inbound WebSocket signaling frames enforce authenticated sender identity and group membership server-side to prevent impersonation.
   - Bounded rate limiting, strict CORS allowlists, tight JSON body limits, and hardened HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`) apply across all API endpoints.

5. **Public Repository & Supply-Chain Hygiene:**
   - `.env`, private keys, certificates, local databases, and operational infrastructure identifiers are excluded via `.gitignore` and audited automatically in CI.
   - Dependencies are pinned via `Cargo.lock` and audited via `deny.toml` (`cargo-deny`) and `cargo-audit`.
