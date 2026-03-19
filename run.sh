#!/usr/bin/env bash
# Capture all network calls made by the claude CLI.
# Saves to ./data/network_captures/<version>/network.json + prompt.md

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROXY_PORT="${PROXY_PORT:-9999}"

# Start the proxy in the background
node "$SCRIPT_DIR/proxy.js" &
PROXY_PID=$!

# Give proxy a moment to bind
sleep 1

# Run claude through the proxy
echo "Running: claude $*"
echo "─────────────────────────────────────────"
HTTPS_PROXY="http://127.0.0.1:$PROXY_PORT" \
HTTP_PROXY="http://127.0.0.1:$PROXY_PORT" \
NODE_TLS_REJECT_UNAUTHORIZED=0 \
  claude "$@" < /dev/null

echo "─────────────────────────────────────────"

# Stop proxy (triggers markdown generation in shutdown handler)
kill -INT $PROXY_PID 2>/dev/null || true
wait $PROXY_PID 2>/dev/null || true
