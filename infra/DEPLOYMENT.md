# Self-Hosted Node Deployment Guide

This guide describes how to run the Telepathy backend on an always-on self-hosted ARM64/x86_64 node with:

- Zero open router ports and zero end-user VPNs (via an HTTPS reverse tunnel such as **Tailscale Funnel** or **Cloudflare Tunnel**)
- Zero media files stored on the backend host disk (direct client transfers to S3-compatible storage such as **Cloudflare R2**)
- Low-latency encrypted real-time calls (via **Cloudflare Realtime** TURN/SFU or **LiveKit**)

---

## 1. Prepare Environment Secrets

1. Copy the template file at the repository root:
   ```sh
   cp .env.example .env
   chmod 600 .env
   ```
2. Generate strong secrets locally (never commit `.env`):
   ```sh
   # JWT secret (64 hex chars)
   openssl rand -hex 32

   # PostgreSQL and Valkey passwords
   openssl rand -base64 24
   ```
3. Generate an Ed25519 entitlement signing keypair (used to sign offline-verifiable tier tokens):
   ```sh
   cargo run -p telepathy-server -- --print-entitlement-keypair
   ```
4. Keep `TELEPATHY_INSTANCE_MODE=private_unrestricted` for personal/family deployments.

---

## 2. Start PostgreSQL & Valkey (ARM64)

```sh
docker compose --env-file .env -f infra/docker-compose.yml up -d
docker compose --env-file .env -f infra/docker-compose.yml ps
```

Both services bind strictly to `127.0.0.1` (`5432` and `6379`) and are never exposed to the LAN or Internet.

---

## 3. Configure Cloudflare R2 (Zero-Egress Encrypted Media)

1. In the Cloudflare Dashboard, create an **R2 API Token** scoped strictly to **Object Read & Write** on your single bucket (`telepathy-media-encrypted`).
2. Populate `R2_ACCOUNT_ID`, `R2_BUCKET_NAME`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, and `R2_ENDPOINT_URL` in `.env`.
3. Apply bucket CORS rules so Web clients can upload and fetch byte ranges directly via presigned URLs:
   ```sh
   chmod +x infra/cloudflare/setup-r2.sh
   ./infra/cloudflare/setup-r2.sh
   ```
4. Configure an R2 Object Lifecycle Rule (optional) to expire abandoned incomplete multipart uploads after 1 day.

---

## 4. Configure Real-Time Media Plane (WebRTC + SFrame)

Tailscale Funnel forwards TCP/HTTPS only and does not expose public UDP. Real-time audio/video media uses **Cloudflare Realtime** (default, 1,000 GB/month free shared SFU + TURN) or **LiveKit**:

- **Cloudflare Realtime (`RTC_PROVIDER=cloudflare_realtime`):**
  1. Create a Realtime App and TURN Key in Cloudflare Dashboard.
  2. Set `CF_REALTIME_APP_ID`, `CF_REALTIME_API_TOKEN`, `CF_TURN_KEY_ID`, and `CF_TURN_API_TOKEN` in `.env`.
- **LiveKit (`RTC_PROVIDER=livekit`):**
  1. Set `LIVEKIT_URL`, `LIVEKIT_API_KEY`, and `LIVEKIT_API_SECRET` in `.env`.

All media frames are encrypted client-side using SFrame keys derived from OpenMLS epochs; the TURN/SFU relay only forwards ciphertext.

---

## 5. Run the Axum Backend & Enable Tailscale Funnel

1. Build and run the native ARM64 release binary:
   ```sh
   cargo build --release --manifest-path server-rust/Cargo.toml
   ./server-rust/target/release/telepathy-server
   ```
2. Expose the local loopback server (`127.0.0.1:8080`) via Tailscale Funnel:
   ```sh
   chmod +x infra/tailscale/setup-funnel.sh
   ./infra/tailscale/setup-funnel.sh
   ```
3. Verify external health over HTTPS:
   ```sh
   curl -fsSL https://chat.example.com/healthz
   ```

---

## 6. Always-On Host Hardening Checklist

- Configure automatic service supervision (systemd / launchd) and power-loss auto-restart on the host.
- Schedule encrypted `pg_dump` backups outside the repository on separate encrypted storage.
- Keep tunnel ingress restricted solely to `127.0.0.1:8080`, never exposing PostgreSQL (`5432`) or Valkey (`6379`) beyond loopback.
