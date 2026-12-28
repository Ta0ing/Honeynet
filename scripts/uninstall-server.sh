#!/bin/sh
# Standalone main-product uninstaller for native Linux Honeynet deployments.
# Safely stops and disables systemd units/timers and removes installed binaries
# and unit files. Persistent data and config (/var/lib/honeynet,
# /var/backups/honeynet, /etc/honeynet) are preserved unless --purge-data is set.
set -eu

DRY_RUN=0
PURGE_DATA=0
AUTO_YES=0

SERVER_UNITS="honeynet-server.service honeynet-agent.service honeynet-edge-agent.service honeynet-decoy.service honeynet-pi.service"
BACKUP_TIMERS="honeynet-backup.timer honeynet-verify-backup.timer"
BACKUP_SERVICES="honeynet-backup.service honeynet-verify-backup.service"
ALL_STOP_UNITS="$BACKUP_TIMERS $BACKUP_SERVICES $SERVER_UNITS"
SYSTEMD_DIR=/etc/systemd/system
BINARY_DIRS="/opt/honeynet /usr/local/libexec/honeynet"
DATA_DIRS="/var/lib/honeynet /var/lib/honeynet-agent /var/backups/honeynet /etc/honeynet /etc/honeynet-edge"

usage() {
  cat <<'EOF'
Usage: uninstall-server.sh [OPTIONS]

Safely stop/disable Honeynet systemd services and timers and remove installed
units and binaries. Data and configuration directories are preserved by default.

Options:
  --dry-run      Print planned actions without modifying the host
  --purge-data   Also remove /var/lib/honeynet, /var/lib/honeynet-agent,
                 /var/backups/honeynet, /etc/honeynet, and /etc/honeynet-edge
  -y, --yes      Non-interactive confirmation
  -h, --help     Show this help and exit

Notes:
  - External MySQL/MariaDB databases and ClickHouse volumes are never dropped.
    Use scripts/uninstall-clickhouse.sh to remove ClickHouse containers.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --purge-data) PURGE_DATA=1; shift ;;
    -y|--yes) AUTO_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

run_step() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'PLAN:'
    for arg in "$@"; do
      printf ' %s' "$arg"
    done
    printf '\n'
    return 0
  fi
  "$@"
}

safe_remove_file() {
  target=$1
  if [ -e "$target" ] || [ -L "$target" ]; then
    run_step rm -f -- "$target"
  fi
}

safe_remove_dir() {
  target=$1
  case "$target" in
    ''|/|/etc|/var|/var/lib|/var/backups|/opt|/usr|/usr/local|/usr/local/libexec)
      echo "Refusing to remove protected path: $target" >&2
      exit 1
      ;;
  esac
  if [ -L "$target" ]; then
    echo "WARN: refusing to recursively remove symlinked directory: $target" >&2
    return 0
  fi
  if [ -d "$target" ]; then
    run_step rm -rf -- "$target"
  fi
}

if [ "$(id -u)" -ne 0 ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "WARN: not running as root; continuing because --dry-run is set." >&2
  else
    echo "ERROR: uninstall-server.sh must run as root (try: sudo $0 ...)." >&2
    exit 1
  fi
fi

# Detect whether standalone/edge agent runtime directory belongs to an installed unit.
REMOVE_AGENT_OPT=0
if [ -f "$SYSTEMD_DIR/honeynet-edge-agent.service" ]; then
  REMOVE_AGENT_OPT=1
elif [ -f "$SYSTEMD_DIR/honeynet-agent.service" ] && grep -q '/opt/honeynet-agent/' "$SYSTEMD_DIR/honeynet-agent.service" 2>/dev/null; then
  REMOVE_AGENT_OPT=1
fi

echo "========================================================================"
echo "  Honeynet Server Uninstaller"
echo "========================================================================"
echo "Planned actions:"
echo "  Stop/disable units : $ALL_STOP_UNITS"
echo "  Remove unit files  : $SYSTEMD_DIR/honeynet-*.service / *.timer / *.service.d"
if [ "$REMOVE_AGENT_OPT" -eq 1 ]; then
  echo "  Remove binaries    : $BINARY_DIRS /opt/honeynet-agent"
else
  echo "  Remove binaries    : $BINARY_DIRS"
fi
if [ "$PURGE_DATA" -eq 1 ]; then
  echo "  Purge data/configs : $DATA_DIRS"
else
  echo "  Preserve data      : $DATA_DIRS (pass --purge-data to delete)"
fi
echo "  Note               : MySQL/MariaDB databases and ClickHouse volumes are untouched."

if [ "$DRY_RUN" -eq 0 ] && [ "$AUTO_YES" -eq 0 ]; then
  if [ ! -t 0 ]; then
    echo "ERROR: non-interactive stdin requires --yes (or use --dry-run to preview)." >&2
    exit 2
  fi
  if [ "$PURGE_DATA" -eq 1 ]; then
    printf "WARNING: --purge-data permanently deletes configs, PKI, vault, and backups. Continue? [y/N] "
    read -r answer || answer=n
    case "$answer" in
      y|Y|yes|YES) ;;
      *) echo "Aborted."; exit 0 ;;
    esac
  else
    printf "Proceed with uninstalling Honeynet services and binaries? [y/N] "
    read -r answer || answer=n
    case "$answer" in
      y|Y|yes|YES) ;;
      *) echo "Aborted."; exit 0 ;;
    esac
  fi
fi

if command -v systemctl >/dev/null 2>&1; then
  for unit in $ALL_STOP_UNITS; do
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "PLAN: systemctl stop $unit (if active)"
      echo "PLAN: systemctl disable $unit (if enabled)"
    else
      systemctl stop "$unit" >/dev/null 2>&1 || true
      systemctl disable "$unit" >/dev/null 2>&1 || true
    fi
  done
else
  echo "WARN: systemctl not found; skipping service stop/disable." >&2
fi

for unit in $SERVER_UNITS $BACKUP_SERVICES $BACKUP_TIMERS; do
  safe_remove_file "$SYSTEMD_DIR/$unit"
done
for unit in $SERVER_UNITS; do
  safe_remove_dir "$SYSTEMD_DIR/$unit.d"
done

if command -v systemctl >/dev/null 2>&1; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "PLAN: systemctl daemon-reload"
    echo "PLAN: systemctl reset-failed"
  else
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed >/dev/null 2>&1 || true
  fi
fi

for dir in $BINARY_DIRS; do
  safe_remove_dir "$dir"
done
if [ "$REMOVE_AGENT_OPT" -eq 1 ]; then
  safe_remove_dir /opt/honeynet-agent
fi

if [ "$PURGE_DATA" -eq 1 ]; then
  for dir in $DATA_DIRS; do
    safe_remove_dir "$dir"
  done
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "Dry-run complete. No services stopped and no files removed."
elif [ "$PURGE_DATA" -eq 1 ]; then
  echo "Honeynet services, binaries, configuration, and local data directories were removed."
else
  echo "Honeynet services and binaries were removed."
  echo "Data and configuration directories were preserved ($DATA_DIRS)."
fi
echo "Note: External databases and ClickHouse volumes were not modified."
echo "To remove ClickHouse containers, run scripts/uninstall-clickhouse.sh."
