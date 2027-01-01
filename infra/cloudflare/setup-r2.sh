#!/usr/bin/env bash
set -euo pipefail

# Provision Cloudflare R2 bucket and CORS rules using environment variables.
# Requires wrangler (npm i -g wrangler) or Cloudflare API token with R2 edit scope.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [ -f "$REPO_ROOT/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  source "$REPO_ROOT/.env"
  set +a
fi

: "${R2_BUCKET_NAME:?Set R2_BUCKET_NAME in .env}"
: "${PUBLIC_BASE_URL:?Set PUBLIC_BASE_URL in .env}"

if ! command -v wrangler >/dev/null 2>&1; then
  echo "Error: wrangler CLI not found. Install via: npm install -g wrangler" >&2
  exit 1
fi

echo "Creating R2 bucket '${R2_BUCKET_NAME}' (no-op if it already exists)..."
wrangler r2 bucket create "${R2_BUCKET_NAME}" || true

TMP_CORS="$(mktemp)"
trap 'rm -f "$TMP_CORS"' EXIT

cat >"$TMP_CORS" <<EOF
[
  {
    "AllowedOrigins": [
      "${PUBLIC_BASE_URL}",
      "http://127.0.0.1:8765"
    ],
    "AllowedMethods": ["GET", "PUT", "HEAD"],
    "AllowedHeaders": [
      "Content-Type",
      "Content-Length",
      "Range",
      "If-Match",
      "If-None-Match"
    ],
    "ExposeHeaders": [
      "ETag",
      "Content-Length",
      "Content-Range",
      "Accept-Ranges"
    ],
    "MaxAgeSeconds": 3600
  }
]
EOF

echo "Applying CORS policy to '${R2_BUCKET_NAME}'..."
wrangler r2 bucket cors set "${R2_BUCKET_NAME}" --file "$TMP_CORS"

echo "Done. R2 bucket '${R2_BUCKET_NAME}' is ready for direct presigned client transfers."
