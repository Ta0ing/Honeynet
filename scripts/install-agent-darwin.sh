#!/bin/sh
set -eu

SERVER_URL=${HONEYPOT_PUBLIC_URL:-}
AGENT_URL=${HONEYPOT_AGENT_PUBLIC_URL:-}
CA_SHA256=${HONEYPOT_CA_SHA256:-}
NODE_ID=${HONEYPOT_NODE_ID:-}
REGISTRATION_TOKEN=${HONEYPOT_REGISTRATION_TOKEN:-}
PROXY_URL=${HONEYPOT_PROXY_URL:-}
DOMAIN_HINT=${HONEYPOT_NETWORK_DOMAIN:-}
TLS_SERVER_NAME=${HONEYPOT_TLS_SERVER_NAME:-}
START_SERVICE=1

PREFIX=/Library/Honeynet/agent
BIN=$PREFIX/bin/honeynet-agent
GUARD=$PREFIX/libexec/honeynet-agent-guard
CONFIG_DIR="/Library/Application Support/Honeynet"
CONFIG_PATH="$CONFIG_DIR/agent.json"
STATE_DIR="$CONFIG_DIR/state"
LOG_DIR="/Library/Logs/Honeynet"
TEMPLATE_BASE=$PREFIX/templates/web
PLIST_TARGET=/Library/LaunchDaemons/com.honeynet.agent.plist

usage() {
  echo "Usage: $0 --server URL --agent-url URL --ca-sha256 SHA256 --node-id ID --token TOKEN [--proxy URL] [--domain DOMAIN] [--tls-server-name HOST] [--no-start]"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --server) SERVER_URL=$2; shift 2 ;;
    --agent-url) AGENT_URL=$2; shift 2 ;;
    --ca-sha256) CA_SHA256=$2; shift 2 ;;
    --node-id) NODE_ID=$2; shift 2 ;;
    --token) REGISTRATION_TOKEN=$2; shift 2 ;;
    --proxy) PROXY_URL=$2; shift 2 ;;
    --domain) DOMAIN_HINT=$2; shift 2 ;;
    --tls-server-name) TLS_SERVER_NAME=$2; shift 2 ;;
    --no-start) START_SERVICE=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$SERVER_URL" ] && [ -n "$AGENT_URL" ] && [ -n "$CA_SHA256" ] && [ -n "$NODE_ID" ] && [ -n "$REGISTRATION_TOKEN" ] || {
  echo "server, agent-url, ca-sha256, node-id and token are required" >&2
  exit 2
}
[ "$(id -u)" -eq 0 ] || { echo "Honeynet macOS Agent installer must run as root" >&2; exit 1; }
command -v launchctl >/dev/null 2>&1 || { echo "launchctl is required on macOS" >&2; exit 1; }

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PACKAGE_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
SOURCE_BIN=$PACKAGE_ROOT/bin/honeynet-agent
SOURCE_GUARD=$PACKAGE_ROOT/bin/honeynet-agent-guard
SOURCE_TEMPLATES=$PACKAGE_ROOT/templates/web/services
SOURCE_PLIST=$PACKAGE_ROOT/deploy/launchd/com.honeynet.agent.plist

for required in "$SOURCE_BIN" "$SOURCE_GUARD" "$SOURCE_TEMPLATES/config.json" "$SOURCE_PLIST"; do
  [ -f "$required" ] || { echo "Incomplete macOS Agent package: missing $required" >&2; exit 1; }
done

launchctl bootout system/com.honeynet.agent >/dev/null 2>&1 || true

install -d -m 0700 -o root -g wheel "$CONFIG_DIR" "$STATE_DIR"
install -d -m 0755 -o root -g wheel "$PREFIX/bin" "$PREFIX/libexec" "$TEMPLATE_BASE" "$LOG_DIR"
install -m 0755 -o root -g wheel "$SOURCE_BIN" "$BIN.new"
mv -f "$BIN.new" "$BIN"
install -m 0755 -o root -g wheel "$SOURCE_GUARD" "$GUARD"
rm -rf "$TEMPLATE_BASE/services"
cp -R "$SOURCE_TEMPLATES" "$TEMPLATE_BASE/services"
chown -R root:wheel "$TEMPLATE_BASE"

set -- \
  --config "$CONFIG_PATH" \
  --server "$SERVER_URL" \
  --agent-url "$AGENT_URL" \
  --ca-sha256 "$CA_SHA256" \
  --node-id "$NODE_ID" \
  --registration-token "$REGISTRATION_TOKEN" \
  --force-enroll \
  --state-dir "$STATE_DIR" \
  --template-root "$TEMPLATE_BASE/services"

if [ -n "$PROXY_URL" ]; then
  set -- "$@" --proxy "$PROXY_URL"
fi
if [ -n "$DOMAIN_HINT" ]; then
  set -- "$@" --domain "$DOMAIN_HINT"
fi
if [ -n "$TLS_SERVER_NAME" ]; then
  set -- "$@" --tls-server-name "$TLS_SERVER_NAME"
fi

"$BIN" "$@" --init-only
"$BIN" --config "$CONFIG_PATH" --enroll-only

install -m 0644 -o root -g wheel "$SOURCE_PLIST" "$PLIST_TARGET"
if [ "$START_SERVICE" -eq 1 ]; then
  launchctl bootstrap system "$PLIST_TARGET"
  launchctl kickstart -k system/com.honeynet.agent
fi

echo "Honeynet macOS Agent installed for node $NODE_ID"
echo "Status: sudo launchctl print system/com.honeynet.agent"
