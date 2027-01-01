#!/usr/bin/env bash
set -euo pipefail

# Configure Tailscale Funnel on macOS Apple Silicon to expose ONLY the local
# Telepathy Axum API/WebSocket server on public HTTPS (443) with zero open
# router ports and zero end-user VPN requirements.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [ -f "$REPO_ROOT/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  source "$REPO_ROOT/.env"
  set +a
fi

FUNNEL_PORT="${TAILSCALE_FUNNEL_PORT:-443}"
TARGET_URL="${TAILSCALE_TARGET_LOCAL_URL:-http://127.0.0.1:8080}"

if ! command -v tailscale >/dev/null 2>&1; then
  echo "Error: tailscale CLI not found in PATH." >&2
  exit 1
fi

echo "Checking Tailscale daemon status..."
tailscale status >/dev/null

echo "Enabling Tailscale Funnel (HTTPS :${FUNNEL_PORT} -> ${TARGET_URL})..."
tailscale funnel --bg --https="${FUNNEL_PORT}" "${TARGET_URL}"

echo ""
echo "Active Funnel configuration:"
tailscale funnel status

echo ""
echo "Note: Update PUBLIC_BASE_URL and PUBLIC_WS_URL in .env to match your"
echo "assigned https://<node>.<tailnet>.ts.net address."
