#!/bin/sh
set -eu

VERSION=${1:-0.28.2-dev}
TARGET_OS=${2:-linux}
TARGET_ARCH=${3:-amd64}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib/release.sh"
supported=false
for target in $AGENT_TARGETS; do
  if [ "$target" = "$TARGET_OS/$TARGET_ARCH" ]; then supported=true; break; fi
done
if [ "$supported" = false ]; then echo "Supported Agent targets: $AGENT_TARGETS" >&2; exit 2; fi

prepare_release
NAME=honeynet-agent-$VERSION-$TARGET_OS-$TARGET_ARCH
STAGE=$WORK/$NAME
mkdir -p "$STAGE/bin" "$STAGE/scripts"
copy_templates "$STAGE/templates/web"
copy_release_docs "$STAGE"
if [ "$TARGET_OS" = linux ]; then
  build_binary linux "$TARGET_ARCH" "$STAGE/bin/honeynet-agent" agent
  build_binary linux "$TARGET_ARCH" "$STAGE/bin/honeynet-agent-guard" agent-guard
  mkdir -p "$STAGE/deploy/systemd"
  cp "$ROOT/scripts/install-agent.sh" "$STAGE/scripts/"
  cp "$ROOT/deploy/systemd/honeynet-node-agent.service" "$ROOT/deploy/systemd/honeynet-decoy.service" \
    "$ROOT/deploy/systemd/40-decoy-local.conf" "$STAGE/deploy/systemd/"
  chmod 0755 "$STAGE/scripts/install-agent.sh"
else
  build_binary windows "$TARGET_ARCH" "$STAGE/bin/honeynet-agent.exe" agent
  cp "$ROOT/scripts/install-agent.ps1" "$STAGE/scripts/"
fi
publish_release
