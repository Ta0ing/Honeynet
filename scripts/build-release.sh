#!/bin/sh
set -eu

VERSION=${1:-0.27.0-dev}
TARGET_OS=${2:-linux}
TARGET_ARCH=${3:-amd64}
PACKAGE_MODE=${4:-full}
case "$TARGET_OS/$TARGET_ARCH" in
  linux/amd64|linux/arm64|windows/386|windows/amd64) ;;
  *) echo "Supported Server targets: linux/amd64, linux/arm64, windows/386, windows/amd64." >&2; exit 2 ;;
esac
case "$PACKAGE_MODE" in
  full|server-only) ;;
  *) echo "Package mode must be full or server-only." >&2; exit 2 ;;
esac

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/lib/release.sh"
prepare_release
require_command node
require_command npm
node -e '
  const [major, minor] = process.versions.node.split(".").map(Number)
  if (major < 22 || (major === 22 && minor < 19)) {
    console.error("Node.js 22.19.0 or newer is required for the console build.")
    process.exit(1)
  }
'
NAME=honeynet-server-$VERSION-$TARGET_OS-$TARGET_ARCH
if [ "$PACKAGE_MODE" = server-only ]; then
  NAME=honeynet-server-only-$VERSION-$TARGET_OS-$TARGET_ARCH
fi
STAGE=$WORK/$NAME
mkdir -p "$STAGE/bin" "$STAGE/web" "$STAGE/configs" "$STAGE/scripts" "$STAGE/rules/builtin" "$STAGE/migrations/clickhouse"
[ -d "$ROOT/cve-rules-decrypted/Yara" ] || { echo "Missing cve-rules-decrypted/Yara" >&2; exit 1; }
if [ "$PACKAGE_MODE" = full ]; then
  copy_templates "$STAGE/templates/web"
else
  : > "$STAGE/SERVER_ONLY"
fi

# Keep npm ci and Vite away from the developer's node_modules, .env and dist.
mkdir "$WORK/console"
(
  cd "$ROOT/web"
  cp -R package.json package-lock.json tsconfig*.json vite.config.ts index.html src public "$WORK/console/"
  cd "$WORK/console"
  npm ci --ignore-scripts --include=dev --no-fund --no-audit
  npm run build
  mv dist "$STAGE/web/"
)

suffix=
if [ "$TARGET_OS" = windows ]; then suffix=.exe; fi
build_binary "$TARGET_OS" "$TARGET_ARCH" "$STAGE/bin/honeynet-server$suffix" server
if [ "$PACKAGE_MODE" = full ]; then
  build_downloads "$STAGE/downloads" "$STAGE/templates/web"
  cp "$STAGE/downloads/honeynet-agent-$TARGET_OS-$TARGET_ARCH$suffix" "$STAGE/bin/honeynet-agent$suffix"
  if [ "$TARGET_OS" = linux ]; then
    cp "$STAGE/downloads/honeynet-agent-guard-linux-$TARGET_ARCH" "$STAGE/bin/honeynet-agent-guard"
  fi
fi
cp "$ROOT/configs/server.example.yaml" "$STAGE/configs/"
cp "$ROOT/configs/analytics.example.yaml" "$STAGE/configs/"
cp -R "$ROOT/migrations/clickhouse/." "$STAGE/migrations/clickhouse/"
cp -R "$ROOT/cve-rules-decrypted/Yara/." "$STAGE/rules/builtin/"
cp "$ROOT/README.md" "$STAGE/"
mkdir -p "$STAGE/docs/reviews"
cp "$ROOT"/docs/reviews/*.md "$STAGE/docs/reviews/"
cp "$ROOT/LICENSE" "$STAGE/"
cp "$ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/"
if [ -f "$ROOT/data/ipip.ipdb" ]; then
  mkdir -p "$STAGE/geoip"
  cp "$ROOT/data/ipip.ipdb" "$STAGE/geoip/ipip.ipdb"
fi

if [ "$TARGET_OS" = linux ]; then
  mkdir -p "$STAGE/deploy/systemd" "$STAGE/deploy/clickhouse/init" "$STAGE/scripts/lib"
  cp "$ROOT/scripts/install-server.sh" "$STAGE/scripts/"
  cp "$ROOT/scripts/check-migration.sh" "$STAGE/scripts/"
  if [ "$PACKAGE_MODE" = full ]; then
    for script in check-first-boot.py backup-honeynet.sh verify-backup.sh export-backup.sh offsite.py offsite-drill.sh; do
      cp "$ROOT/scripts/$script" "$STAGE/scripts/"
      chmod 0755 "$STAGE/scripts/$script"
    done
    cp "$ROOT/deploy/systemd/honeynet-backup.service" "$ROOT/deploy/systemd/honeynet-backup.timer" "$STAGE/deploy/systemd/"
  fi
  chmod 0755 "$STAGE/scripts/check-migration.sh"
  cp "$ROOT/scripts/lib/network.sh" "$STAGE/scripts/lib/"
  cp "$ROOT/deploy/systemd/honeynet-server.service" "$ROOT/deploy/systemd/honeynet-pi.service" \
    "$ROOT/deploy/systemd/20-pi-local.conf" "$STAGE/deploy/systemd/"
  cp "$ROOT/deploy/clickhouse/compose.yaml" "$STAGE/deploy/clickhouse/"
  cp "$ROOT/deploy/clickhouse/init/bootstrap.sh" "$STAGE/deploy/clickhouse/init/"
  for clickhouse_script in install-clickhouse.sh migrate-clickhouse.sh smoke-clickhouse.sh uninstall-clickhouse.sh; do
    cp "$ROOT/scripts/$clickhouse_script" "$STAGE/scripts/"
    chmod 0755 "$STAGE/scripts/$clickhouse_script"
  done
  if [ "$PACKAGE_MODE" = full ]; then
    cp "$ROOT/deploy/systemd/honeynet-agent.service" "$STAGE/deploy/systemd/"
  fi
  chmod 0755 "$STAGE/scripts/install-server.sh"
else
  cp "$ROOT/scripts/install-server.ps1" "$STAGE/scripts/"
fi

publish_release
