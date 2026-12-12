#!/bin/sh
set -eu

VERSION=${1:-0.26.0-dev}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib/release.sh"
prepare_release "${2:-downloads}"
copy_templates "$WORK/web"
build_downloads "$WORK/downloads" "$WORK/web"
mv -f "$WORK/downloads/"* "$OUTPUT/"
echo "Agent downloads prepared at $OUTPUT"
