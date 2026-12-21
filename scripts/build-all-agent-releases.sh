#!/bin/sh
set -eu

VERSION=${1:-0.29.0-dev}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

. "$SCRIPT_DIR/lib/release.sh"
for target in $AGENT_TARGETS; do
  target_os=${target%/*}
  target_arch=${target#*/}
  "$SCRIPT_DIR/build-agent-release.sh" "$VERSION" "$target_os" "$target_arch"
done
