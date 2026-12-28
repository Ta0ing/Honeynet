#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
NETWORK_LIB=$SCRIPT_DIR/lib/network.sh
[ -r "$NETWORK_LIB" ] || { echo "Incomplete release package: missing $NETWORK_LIB" >&2; exit 1; }
. "$NETWORK_LIB"

PREFIX=/opt/honeynet
LIBEXEC_DIR=/usr/local/libexec/honeynet
CONFIG_DIR=/etc/honeynet
CONFIG_PATH=$CONFIG_DIR/server.yaml
BOOTSTRAP=$CONFIG_DIR/.server-bootstrap
BOOTSTRAP_SAVED=0
PASSWORD_FROM_BOOTSTRAP=0
INITIAL_CREDS_FILE=$CONFIG_DIR/.initial-admin-credentials
INITIAL_CREDS_SAVED=0
ADMIN_LOGIN_VERIFIED=0
ADMIN_PASSWORD_SCRUBBED=0
AGENT_CONFIG=$CONFIG_DIR/builtin-agent.json
AGENT_STATE=/var/lib/honeynet-agent
SERVER_UNIT=/etc/systemd/system/honeynet-server.service
AGENT_UNIT=/etc/systemd/system/honeynet-agent.service
BUILTIN_AGENT_BIN=$PREFIX/agent/bin/honeynet-agent
BUILTIN_AGENT_GUARD=$PREFIX/agent/libexec/honeynet-agent-guard
LISTEN=:8080
AGENT_LISTEN=:8443
AGENT_PUBLIC_URL=${HONEYPOT_AGENT_PUBLIC_URL:-}
PKI_DIR=/var/lib/honeynet/pki
VAULT_DIR=/var/lib/honeynet/vault
INGEST_WAL_DIR=/var/lib/honeynet/ingest-wal
WEB_BUNDLES_DIR=/var/lib/honeynet/web-bundles
BACKUP_STORE=/var/backups/honeynet
INSTALL_STATE_DIR=/var/lib/honeynet
INSTALL_STATE=$INSTALL_STATE_DIR/install-state.json
PRE_UPGRADE_CHECK_SCRIPT=$SCRIPT_DIR/check-migration.sh
BACKUP_SCRIPT=$SCRIPT_DIR/backup-honeynet.sh
VERIFY_BACKUP_SCRIPT=$SCRIPT_DIR/verify-backup.sh
PHASE_VERIFY_ARCHIVE=pending
PHASE_PREFLIGHT=pending
PHASE_PRE_UPGRADE_CHECK=pending
PHASE_PRE_UPGRADE_BACKUP=pending
PHASE_CLICKHOUSE_RUNTIME=pending
PHASE_STAGE_FILES=pending
PHASE_CONVERGE_SERVICES=pending
PHASE_POST_BOOT_VERIFY=pending
LAST_BACKUP_SNAPSHOT=
INSTALLED_VERSION=unknown
RELEASE_SHA=
PRE_UPGRADE_CHECK_OK=0
PRE_UPGRADE_BACKUP_OK=0
MYSQL_DSN=${HONEYPOT_DATABASE_DSN:-}
PUBLIC_URL=${HONEYPOT_PUBLIC_URL:-}
CONSOLE_TLS_ENABLED=${HONEYPOT_TLS_ENABLED:-false}
ADMIN_USER=${HONEYPOT_ADMIN_USERNAME:-admin}
ADMIN_PASSWORD=${HONEYPOT_ADMIN_PASSWORD:-}
JWT_SECRET=${HONEYPOT_JWT_SECRET:-}
BUILTIN_TOKEN=${HONEYPOT_BUILTIN_AGENT_TOKEN:-}
IPIP_DB=${HONEYPOT_IPIP_DB_PATH:-}
IPIP_LANGUAGE=${HONEYPOT_IPIP_LANGUAGE:-CN}
INSTALLED_IPIP_DB=/var/lib/honeynet/ipip.ipdb
THREAT_INTEL_ENABLED=${HONEYPOT_THREAT_INTEL_ENABLED:-false}
THREAT_INTEL_STATE=/var/lib/honeynet/threat-intelligence
THREAT_INTEL_DB=${HONEYPOT_THREAT_INTEL_DB_PATH:-$THREAT_INTEL_STATE/intelligence.db}
THREAT_INTEL_URL=${HONEYPOT_THREAT_INTEL_DOWNLOAD_URL:-}
THREAT_INTEL_INTERVAL=${HONEYPOT_THREAT_INTEL_UPDATE_INTERVAL:-24h}
THREAT_INTEL_PASSWORD=${HONEYPOT_THREAT_INTEL_ARCHIVE_PASSWORD:-}
THREAT_INTEL_ENV=$CONFIG_DIR/threat-intelligence.env
START_SERVICES=1
ENABLE_BUILTIN=1
COLOCATED_BUILTIN_AGENT=0
SEED_LOCAL_ONLY=false
ENABLE_CLICKHOUSE=1
CLICKHOUSE_MODE=auto
RESOLVED_CLICKHOUSE_MODE=
CLICKHOUSE_FALLBACK_NOTE=
READY_STABLE_SECONDS=${HONEYNET_READY_STABLE_SECONDS:-20}
CLICKHOUSE_PREVIOUSLY_RUNNING=0
CLICKHOUSE_BACKUP=
CLICKHOUSE_HAD_DEPLOY=0
CLICKHOUSE_HAD_MIGRATIONS=0
CLICKHOUSE_ENV_EXISTED=0
ANALYTICS_CONFIG_EXISTED=0

usage() {
  echo "Usage: $0 --mysql-dsn DSN [--public-url URL] [--listen :8080|[::]:8080] [--console-tls|--no-console-tls] [--agent-listen :8443|[::]:8443] [--agent-public-url URL] [--admin-user USER] [--admin-password PASSWORD] [--jwt-secret SECRET] [--ipip-db FILE] [--local-builtin] [--server-only|--skip-builtin-agent] [--clickhouse-mode auto|native|docker|optional|skip] [--skip-clickhouse] [--no-start]"
}

random_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

yaml_quote() {
  escaped=$(printf '%s' "$1" | sed "s/'/''/g")
  printf "'%s'" "$escaped"
}

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n\r\t' '   '
}

utc_timestamp() {
  if command -v date >/dev/null 2>&1; then
    date -u '+%Y-%m-%dT%H:%M:%SZ'
  else
    printf 'unknown'
  fi
}

install_state_safe() {
  [ ! -L "$INSTALL_STATE" ] || return 1
  if [ -e "$INSTALL_STATE" ]; then
    [ -f "$INSTALL_STATE" ] && [ "$(stat -c '%u:%a:%h' "$INSTALL_STATE")" = 0:600:1 ] || return 1
  fi
}

phase_status() {
  phase_key=$1
  [ -f "$INSTALL_STATE" ] && install_state_safe || return 0
  awk -v key="$phase_key" '
    match($0, "\"" key "\"[[:space:]]*:[[:space:]]*\"[^\"]+\"") {
      entry = substr($0, RSTART, RLENGTH)
      sub(/^[^:]*:[[:space:]]*"/, "", entry)
      sub(/"$/, "", entry)
      print entry
      exit
    }
  ' "$INSTALL_STATE"
}

set_phase_var() {
  case "$1" in
    verify-archive) PHASE_VERIFY_ARCHIVE=$2 ;;
    preflight) PHASE_PREFLIGHT=$2 ;;
    pre-upgrade-check) PHASE_PRE_UPGRADE_CHECK=$2 ;;
    pre-upgrade-backup) PHASE_PRE_UPGRADE_BACKUP=$2 ;;
    clickhouse-runtime) PHASE_CLICKHOUSE_RUNTIME=$2 ;;
    stage-files) PHASE_STAGE_FILES=$2 ;;
    converge-services) PHASE_CONVERGE_SERVICES=$2 ;;
    post-boot-verify) PHASE_POST_BOOT_VERIFY=$2 ;;
  esac
}

load_install_state() {
  if [ -e "$INSTALL_STATE" ] || [ -L "$INSTALL_STATE" ]; then
    install_state_safe || { echo "Invalid or unsafe install state ledger: $INSTALL_STATE" >&2; exit 1; }
    for p in verify-archive preflight pre-upgrade-check pre-upgrade-backup clickhouse-runtime stage-files converge-services post-boot-verify; do
      val=$(phase_status "$p")
      [ -z "$val" ] || set_phase_var "$p" "$val"
    done
  fi
}

save_install_state() {
  install_state_safe || { echo "Invalid or unsafe install state ledger: $INSTALL_STATE" >&2; exit 1; }
  install -d -m 0755 -o root -g root "$INSTALL_STATE_DIR"
  state_tmp=$(mktemp "$INSTALL_STATE_DIR/.install-state.XXXXXX")
  chmod 0600 "$state_tmp"
  updated_at=$(utc_timestamp)
  if ! printf '{\n  "schema_version": 1,\n  "updated_at": "%s",\n  "installed_version": "%s",\n  "release_sha": "%s",\n  "node_ip": "%s",\n  "last_backup_snapshot": "%s",\n  "phases": {\n    "verify-archive": "%s",\n    "preflight": "%s",\n    "pre-upgrade-check": "%s",\n    "pre-upgrade-backup": "%s",\n    "clickhouse-runtime": "%s",\n    "stage-files": "%s",\n    "converge-services": "%s",\n    "post-boot-verify": "%s"\n  }\n}\n' \
    "$(json_escape "$updated_at")" \
    "$(json_escape "$INSTALLED_VERSION")" \
    "$(json_escape "$RELEASE_SHA")" \
    "$(json_escape "${HOST_IP:-}")" \
    "$(json_escape "$LAST_BACKUP_SNAPSHOT")" \
    "$(json_escape "$PHASE_VERIFY_ARCHIVE")" \
    "$(json_escape "$PHASE_PREFLIGHT")" \
    "$(json_escape "$PHASE_PRE_UPGRADE_CHECK")" \
    "$(json_escape "$PHASE_PRE_UPGRADE_BACKUP")" \
    "$(json_escape "$PHASE_CLICKHOUSE_RUNTIME")" \
    "$(json_escape "$PHASE_STAGE_FILES")" \
    "$(json_escape "$PHASE_CONVERGE_SERVICES")" \
    "$(json_escape "$PHASE_POST_BOOT_VERIFY")" > "$state_tmp" || \
     ! mv -f "$state_tmp" "$INSTALL_STATE"; then
    rm -f "$state_tmp"
    echo "Failed to update install state ledger: $INSTALL_STATE" >&2
    exit 1
  fi
}

mark_phase() {
  set_phase_var "$1" "$2"
  save_install_state
}

run_phase() {
  phase_name=$1
  verify_fn=$2
  apply_fn=$3
  if [ "$(phase_status "$phase_name")" = completed ] && "$verify_fn"; then
    set_phase_var "$phase_name" completed
    return 0
  fi
  "$apply_fn"
  if ! "$verify_fn"; then
    echo "Install phase verification failed: $phase_name" >&2
    exit 1
  fi
  mark_phase "$phase_name" completed
}

parse_mysql_dsn() {
  raw_dsn=$1
  DB_USER=
  DB_PASS=
  DB_PROTO=
  DB_HOST=
  DB_PORT=
  DB_SOCKET=
  DB_NAME=
  parsed=$(awk -v dsn="$raw_dsn" '
    BEGIN {
      q = index(dsn, "?")
      if (q > 0) dsn = substr(dsn, 1, q - 1)
      s = index(dsn, "/")
      if (s == 0) exit 1
      db = substr(dsn, s + 1)
      head = substr(dsn, 1, s - 1)
      at = 0
      for (i = length(head); i >= 1; i--) {
        if (substr(head, i, 1) == "@") { at = i; break }
      }
      if (at == 0 || db == "") exit 1
      creds = substr(head, 1, at - 1)
      addr = substr(head, at + 1)
      colon = index(creds, ":")
      if (colon > 0) {
        user = substr(creds, 1, colon - 1)
        pass = substr(creds, colon + 1)
      } else {
        user = creds
        pass = ""
      }
      proto = ""; host = ""; port = ""; sock = ""
      if (substr(addr, 1, 4) == "tcp(" && substr(addr, length(addr), 1) == ")") {
        proto = "tcp"
        inner = substr(addr, 5, length(addr) - 5)
        if (substr(inner, 1, 1) == "[") {
          rb = index(inner, "]")
          if (rb == 0) exit 1
          host = substr(inner, 2, rb - 2)
          rest = substr(inner, rb + 1)
          if (substr(rest, 1, 1) == ":") port = substr(rest, 2)
        } else {
          hc = index(inner, ":")
          if (hc > 0) {
            host = substr(inner, 1, hc - 1)
            port = substr(inner, hc + 1)
          } else {
            host = inner
          }
        }
      } else if (substr(addr, 1, 5) == "unix(" && substr(addr, length(addr), 1) == ")") {
        proto = "unix"
        sock = substr(addr, 6, length(addr) - 6)
      } else {
        exit 1
      }
      print "user=" user
      print "pass=" pass
      print "proto=" proto
      print "host=" host
      print "port=" port
      print "sock=" sock
      print "db=" db
    }
  ') || return 1
  DB_USER=$(printf '%s\n' "$parsed" | sed -n 's/^user=//p' | sed -n '1p')
  DB_PASS=$(printf '%s\n' "$parsed" | sed -n 's/^pass=//p' | sed -n '1p')
  DB_PROTO=$(printf '%s\n' "$parsed" | sed -n 's/^proto=//p' | sed -n '1p')
  DB_HOST=$(printf '%s\n' "$parsed" | sed -n 's/^host=//p' | sed -n '1p')
  DB_PORT=$(printf '%s\n' "$parsed" | sed -n 's/^port=//p' | sed -n '1p')
  DB_SOCKET=$(printf '%s\n' "$parsed" | sed -n 's/^sock=//p' | sed -n '1p')
  DB_NAME=$(printf '%s\n' "$parsed" | sed -n 's/^db=//p' | sed -n '1p')
}

# The Server seeds MySQL before opening its listeners. A failed first start
# can leave a real admin account even after rolling back server.yaml.
read_bootstrap() {
  [ -f "$BOOTSTRAP" ] && [ ! -L "$BOOTSTRAP" ] &&
    [ "$(stat -c '%u:%a:%h' "$BOOTSTRAP")" = 0:600:1 ] || return 1
  {
    IFS= read -r format && [ "$format" = honeynet-bootstrap-v1 ] &&
    IFS= read -r ADMIN_USER && IFS= read -r ADMIN_PASSWORD &&
    IFS= read -r JWT_SECRET && IFS= read -r BUILTIN_TOKEN &&
    IFS= read -r saved_local && ! IFS= read -r extra && [ -z "$extra" ]
  } < "$BOOTSTRAP" || return 1
  [ -n "$ADMIN_USER" ] && [ -n "$ADMIN_PASSWORD" ] && [ -n "$JWT_SECRET" ] && [ -n "$BUILTIN_TOKEN" ] || return 1
  case "$saved_local" in true) SEED_LOCAL_ONLY=true ;; false) ;; *) return 1 ;; esac
  BOOTSTRAP_SAVED=1
  PASSWORD_FROM_BOOTSTRAP=1
}

save_bootstrap() {
  temp=$(mktemp "$CONFIG_DIR/.server-bootstrap.XXXXXX")
  if ! chmod 0600 "$temp" ||
     ! printf '%s\n' honeynet-bootstrap-v1 "$ADMIN_USER" "$ADMIN_PASSWORD" "$JWT_SECRET" "$BUILTIN_TOKEN" "$SEED_LOCAL_ONLY" > "$temp" ||
     ! ln -T "$temp" "$BOOTSTRAP"; then
    rm -f "$temp"
    return 1
  fi
  rm -f "$temp"
  BOOTSTRAP_SAVED=1
}

check_agent_ownership() {
  # Standalone and built-in Agents share the historical unit name and state
  # path. Only a known built-in installation may be upgraded in place.
  unit=$(systemctl show -p LoadState -p ExecStart honeynet-agent.service 2>/dev/null || true)
  if ! printf '%s\n' "$unit" | grep -qx 'LoadState=not-found'; then
    [ -f "$CONFIG_PATH" ] && [ -f "$AGENT_CONFIG" ] || return 1
    printf '%s\n' "$unit" | grep -Fq "$AGENT_CONFIG" || return 1
  fi
  if [ -e "$AGENT_UNIT" ] || [ -L "$AGENT_UNIT" ]; then
    [ -f "$CONFIG_PATH" ] && [ -f "$AGENT_CONFIG" ] && grep -Fq "$AGENT_CONFIG" "$AGENT_UNIT" || return 1
  fi
  if [ ! -f "$CONFIG_PATH" ]; then
    [ ! -e "$CONFIG_DIR/agent.json" ] && [ ! -e "$AGENT_CONFIG" ] || return 1
    [ ! -d "$AGENT_STATE" ] || [ -z "$(find "$AGENT_STATE" -mindepth 1 -print -quit)" ] || return 1
  fi
}

server_tls_enabled_from_config() {
  awk '
    /^[[:space:]]*#/ { next }
    /^[^[:space:]]/ { in_server = ($0 ~ /^server:[[:space:]]*($|#)/) }
    in_server && $0 ~ /^[[:space:]]+tls_enabled[[:space:]]*:/ {
      value = $0
      sub(/^[^:]*:/, "", value)
      sub(/#.*/, "", value)
      gsub(/[[:space:]"'\'' ]/, "", value)
      print tolower(value)
      found = 1
      exit
    }
    END { if (!found) print "false" }
  ' "$1"
}

# Read the small set of scalar network values that the installer itself needs
# from an existing strict YAML configuration. Upgrades preserve server.yaml,
# so health probes and the final status message must follow the addresses the
# new Server will actually bind instead of falling back to installer defaults.
yaml_scalar_from_config() {
  section=$1
  key=$2
  file=$3
  awk -v wanted_section="$section" -v wanted_key="$key" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    /^[^[:space:]][^:]*:[[:space:]]*($|#)/ {
      current = $0
      sub(/:.*/, "", current)
      next
    }
    current == wanted_section && $0 ~ "^[[:space:]]+" wanted_key "[[:space:]]*:" {
      value = $0
      sub(/^[^:]*:/, "", value)
      sub(/[[:space:]]+#.*/, "", value)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
      first = substr(value, 1, 1)
      last = substr(value, length(value), 1)
      if (length(value) >= 2 && first == "\047" && last == "\047") {
        value = substr(value, 2, length(value) - 2)
        gsub(/\047\047/, "\047", value)
      } else if (length(value) >= 2 && first == "\"" && last == "\"") {
        value = substr(value, 2, length(value) - 2)
      }
      print value
      exit
    }
  ' "$file"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mysql-dsn) MYSQL_DSN=$2; shift 2 ;;
    --public-url) PUBLIC_URL=$2; shift 2 ;;
    --listen) LISTEN=$2; shift 2 ;;
    --console-tls) CONSOLE_TLS_ENABLED=true; shift ;;
    --no-console-tls) CONSOLE_TLS_ENABLED=false; shift ;;
    --agent-listen) AGENT_LISTEN=$2; shift 2 ;;
    --agent-public-url) AGENT_PUBLIC_URL=$2; shift 2 ;;
    --admin-user) ADMIN_USER=$2; shift 2 ;;
    --admin-password) ADMIN_PASSWORD=$2; shift 2 ;;
    --jwt-secret) JWT_SECRET=$2; shift 2 ;;
    --ipip-db) IPIP_DB=$2; shift 2 ;;
    --server-only|--skip-builtin-agent) ENABLE_BUILTIN=0; shift ;;
    --local-builtin) SEED_LOCAL_ONLY=true; shift ;;
    --clickhouse-mode) CLICKHOUSE_MODE=$2; shift 2 ;;
    --skip-clickhouse) CLICKHOUSE_MODE=skip; ENABLE_CLICKHOUSE=0; shift ;;
    --no-start) START_SERVICES=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$CLICKHOUSE_MODE" in
  auto|native|docker|optional) ENABLE_CLICKHOUSE=1 ;;
  skip) ENABLE_CLICKHOUSE=0 ;;
  *) echo "Invalid --clickhouse-mode: $CLICKHOUSE_MODE (expected auto, native, docker, optional, or skip)" >&2; exit 2 ;;
esac
case "$READY_STABLE_SECONDS" in
  ''|*[!0-9]*) echo "HONEYNET_READY_STABLE_SECONDS must be a non-negative integer." >&2; exit 2 ;;
esac

native_clickhouse_available() {
  command -v clickhouse-server >/dev/null 2>&1 ||
    (command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files clickhouse-server.service 2>/dev/null | grep -q '^clickhouse-server\.service')
}

docker_compose_available() {
  command -v docker >/dev/null 2>&1 &&
    docker compose version >/dev/null 2>&1 &&
    docker info >/dev/null 2>&1
}

case "$(printf '%s' "$CONSOLE_TLS_ENABLED" | tr '[:upper:]' '[:lower:]')" in
  1|true|yes|on) CONSOLE_TLS_ENABLED=1 ;;
  0|false|no|off|'') CONSOLE_TLS_ENABLED=0 ;;
  *) echo "HONEYPOT_TLS_ENABLED must be true or false." >&2; exit 2 ;;
esac

# Upgrades preserve server.yaml, so startup verification must follow the
# installed configuration rather than a newly supplied command-line switch.
if [ -f "$CONFIG_PATH" ]; then
  configured_value=$(yaml_scalar_from_config server addr "$CONFIG_PATH")
  [ -z "$configured_value" ] || LISTEN=$configured_value
  configured_value=$(yaml_scalar_from_config server public_url "$CONFIG_PATH")
  [ -z "$configured_value" ] || PUBLIC_URL=$configured_value
  configured_value=$(yaml_scalar_from_config agent addr "$CONFIG_PATH")
  [ -z "$configured_value" ] || AGENT_LISTEN=$configured_value
  configured_value=$(yaml_scalar_from_config agent public_url "$CONFIG_PATH")
  [ -z "$configured_value" ] || AGENT_PUBLIC_URL=$configured_value
  case "$(server_tls_enabled_from_config "$CONFIG_PATH")" in
    1|true|yes|on) CONSOLE_TLS_ENABLED=1 ;;
    *) CONSOLE_TLS_ENABLED=0 ;;
  esac
fi

LISTEN_PORT=$(honeynet_listen_port "$LISTEN") || { echo "--listen must use host:PORT syntax; bracket IPv6, for example [::]:8080" >&2; exit 2; }
LISTEN_HOST=$(honeynet_listen_host "$LISTEN") || { echo "Invalid --listen address: $LISTEN" >&2; exit 2; }
case "$LISTEN_PORT" in
  ''|*[!0-9]*) echo "Invalid listen port: $LISTEN_PORT" >&2; exit 2 ;;
esac
if [ "$LISTEN_PORT" -lt 1 ] || [ "$LISTEN_PORT" -gt 65535 ]; then
  echo "Listen port must be between 1 and 65535" >&2
  exit 2
fi
AGENT_PORT=$(honeynet_listen_port "$AGENT_LISTEN") || { echo "--agent-listen must use host:PORT syntax; bracket IPv6, for example [::]:8443" >&2; exit 2; }
AGENT_LISTEN_HOST=$(honeynet_listen_host "$AGENT_LISTEN") || { echo "Invalid --agent-listen address: $AGENT_LISTEN" >&2; exit 2; }
case "$AGENT_PORT" in
  ''|*[!0-9]*) echo "Invalid Agent listen port: $AGENT_PORT" >&2; exit 2 ;;
esac
if [ "$AGENT_PORT" -lt 1 ] || [ "$AGENT_PORT" -gt 65535 ]; then
  echo "Agent listen port must be between 1 and 65535" >&2
  exit 2
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "This installer must run as root." >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd is required by this installer." >&2
  exit 1
fi
if [ "$START_SERVICES" -eq 1 ] && ! command -v curl >/dev/null 2>&1; then
  echo "curl is required to verify the Server health endpoint before committing an installation." >&2
  exit 1
fi

PACKAGE_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
if [ -f "$PACKAGE_ROOT/VERSION" ]; then
  read_ver=$(sed -n '1p' "$PACKAGE_ROOT/VERSION" | tr -d '\r\n')
  [ -z "$read_ver" ] || INSTALLED_VERSION=$read_ver
fi
if [ -f "$PACKAGE_ROOT/SERVER_ONLY" ]; then
  ENABLE_BUILTIN=0
fi
verify_archive_phase() {
  for required in "$PACKAGE_ROOT/bin/honeynet-server" "$PACKAGE_ROOT/web/dist/index.html" "$PACKAGE_ROOT/deploy/systemd/honeynet-server.service"; do
    if [ ! -f "$required" ]; then
      echo "Incomplete release package: missing $required" >&2
      return 1
    fi
  done
  if [ ! -d "$PACKAGE_ROOT/rules/builtin" ] || [ -z "$(find "$PACKAGE_ROOT/rules/builtin" -type f -print -quit)" ]; then
    echo "Incomplete release package: missing built-in rules" >&2
    return 1
  fi
  if [ "$ENABLE_CLICKHOUSE" -eq 1 ]; then
    for required in \
      "$PACKAGE_ROOT/deploy/clickhouse/init/bootstrap.sh" \
      "$PACKAGE_ROOT/migrations/clickhouse/001_security_events.sql" \
      "$PACKAGE_ROOT/migrations/clickhouse/002_event_rollups.sql" \
      "$PACKAGE_ROOT/migrations/clickhouse/003_correlation_columns.sql" \
      "$PACKAGE_ROOT/scripts/install-clickhouse.sh" \
      "$PACKAGE_ROOT/scripts/migrate-clickhouse.sh" \
      "$PACKAGE_ROOT/scripts/smoke-clickhouse.sh" \
      "$PACKAGE_ROOT/scripts/uninstall-clickhouse.sh"; do
      if [ ! -f "$required" ]; then
        if [ "$CLICKHOUSE_MODE" = optional ]; then
          echo "Warning: ClickHouse deployment asset missing ($required); falling back to --clickhouse-mode skip." >&2
          ENABLE_CLICKHOUSE=0
          RESOLVED_CLICKHOUSE_MODE=skip
          CLICKHOUSE_FALLBACK_NOTE=" (optional fallback: incomplete ClickHouse assets)"
          break
        fi
        echo "Incomplete ClickHouse deployment assets: missing $required (use --clickhouse-mode skip or --skip-clickhouse only when an external analytics engine is managed separately)" >&2
        return 1
      fi
    done
  fi
  if [ "$ENABLE_BUILTIN" -eq 1 ]; then
    for required in "$PACKAGE_ROOT/bin/honeynet-agent" "$PACKAGE_ROOT/bin/honeynet-agent-guard" "$PACKAGE_ROOT/templates/web/services/config.json" "$PACKAGE_ROOT/deploy/systemd/honeynet-agent.service"; do
      if [ ! -f "$required" ]; then
        echo "Incomplete built-in Agent package: missing $required (use --server-only to install only Server)" >&2
        return 1
      fi
    done
  fi
  if [ -f "$PACKAGE_ROOT/SHA256SUMS" ] && command -v sha256sum >/dev/null 2>&1; then
    (CDPATH= cd -- "$PACKAGE_ROOT" && sha256sum -c SHA256SUMS >/dev/null) || {
      echo "Release archive checksum verification failed." >&2
      return 1
    }
    RELEASE_SHA=$(sha256sum "$PACKAGE_ROOT/bin/honeynet-server" | awk '{print $1}')
  elif command -v sha256sum >/dev/null 2>&1; then
    RELEASE_SHA=$(sha256sum "$PACKAGE_ROOT/bin/honeynet-server" | awk '{print $1}')
  fi
}
if [ -f "$CONFIG_PATH" ] && [ ! -f "$AGENT_CONFIG" ] && [ "$ENABLE_BUILTIN" -eq 1 ]; then
  if [ -n "$(yaml_scalar_from_config builtin_agent token "$CONFIG_PATH")" ]; then
    echo "Missing $AGENT_CONFIG. Restore it or use --server-only to leave the Agent untouched." >&2
    exit 1
  fi
  echo "Preserving existing Server-only configuration."
  ENABLE_BUILTIN=0
fi
# Phase 1: verify-archive (defer ledger disk write until preflight completes so
# failed preflight checks never create /var/lib/honeynet prematurely).
verify_archive_phase || exit 1
PHASE_VERIFY_ARCHIVE=completed

if [ "$ENABLE_CLICKHOUSE" -eq 1 ]; then
  if [ "$CLICKHOUSE_MODE" = auto ]; then
    if native_clickhouse_available; then
      RESOLVED_CLICKHOUSE_MODE=native
    elif docker_compose_available; then
      RESOLVED_CLICKHOUSE_MODE=docker
    else
      echo "No ClickHouse runtime detected. Install native clickhouse-server + clickhouse-client (recommended without Docker), install and start Docker Engine with Compose v2, or rerun with --clickhouse-mode skip (--skip-clickhouse)." >&2
      exit 1
    fi
  elif [ "$CLICKHOUSE_MODE" = optional ]; then
    if native_clickhouse_available && command -v clickhouse-client >/dev/null 2>&1; then
      RESOLVED_CLICKHOUSE_MODE=native
    elif docker_compose_available && [ -f "$PACKAGE_ROOT/deploy/clickhouse/compose.yaml" ]; then
      RESOLVED_CLICKHOUSE_MODE=docker
    else
      echo "Warning: no ClickHouse runtime (native clickhouse-server+client or Docker Compose v2) detected; falling back to --clickhouse-mode skip (MySQL event storage)." >&2
      ENABLE_CLICKHOUSE=0
      RESOLVED_CLICKHOUSE_MODE=skip
      CLICKHOUSE_FALLBACK_NOTE=" (optional fallback: no ClickHouse or Docker runtime)"
    fi
  else
    RESOLVED_CLICKHOUSE_MODE=$CLICKHOUSE_MODE
  fi
fi
if [ "$ENABLE_CLICKHOUSE" -eq 1 ]; then
  if [ "$RESOLVED_CLICKHOUSE_MODE" = native ]; then
    if ! native_clickhouse_available; then
      echo "Native ClickHouse mode requested, but clickhouse-server (or clickhouse-server.service) was not found. Install clickhouse-server and clickhouse-client, or rerun with --clickhouse-mode docker|skip." >&2
      exit 1
    fi
    command -v clickhouse-client >/dev/null 2>&1 || {
      echo "Native ClickHouse mode requires clickhouse-client. Install clickhouse-client, or rerun with --clickhouse-mode docker|skip." >&2
      exit 1
    }
  else
    if [ ! -f "$PACKAGE_ROOT/deploy/clickhouse/compose.yaml" ]; then
      echo "Incomplete ClickHouse deployment assets: missing $PACKAGE_ROOT/deploy/clickhouse/compose.yaml (use --clickhouse-mode native|skip)." >&2
      exit 1
    fi
    command -v docker >/dev/null 2>&1 || {
      echo "Docker is required for --clickhouse-mode docker. Install Docker Engine with Compose v2, install native clickhouse-server, or rerun with --clickhouse-mode skip (--skip-clickhouse)." >&2
      exit 1
    }
    docker compose version >/dev/null 2>&1 || {
      echo "Docker Compose v2 is required for --clickhouse-mode docker. Install docker-compose-plugin, install native clickhouse-server, or rerun with --clickhouse-mode skip (--skip-clickhouse)." >&2
      exit 1
    }
    docker info >/dev/null 2>&1 || {
      echo "Docker daemon is unavailable. Start Docker and retry, install native clickhouse-server, or rerun with --clickhouse-mode skip (--skip-clickhouse)." >&2
      exit 1
    }
  fi
else
  RESOLVED_CLICKHOUSE_MODE=skip
fi
if [ "$ENABLE_BUILTIN" -eq 1 ]; then
  if ! check_agent_ownership; then
    echo "Cannot establish ownership of honeynet-agent.service or its state. Use --server-only to preserve the existing Agent." >&2
    exit 1
  fi
fi
detect_colocated_builtin_agent() {
  COLOCATED_BUILTIN_AGENT=0
  [ "$ENABLE_BUILTIN" -eq 0 ] || return 0
  [ -f "$AGENT_CONFIG" ] || return 0
  unit_info=$(systemctl show -p LoadState -p ExecStart honeynet-agent.service 2>/dev/null || true)
  if [ -n "$unit_info" ] && ! printf '%s\n' "$unit_info" | grep -qx 'LoadState=not-found'; then
    if printf '%s\n' "$unit_info" | grep -Fq "$AGENT_CONFIG"; then
      COLOCATED_BUILTIN_AGENT=1
    fi
    return 0
  fi
  if [ -f "$AGENT_UNIT" ] && grep -Fq "$AGENT_CONFIG" "$AGENT_UNIT"; then
    COLOCATED_BUILTIN_AGENT=1
  fi
}
detect_colocated_builtin_agent
# A packaged sample must never replace the operator's installed database.
if [ -z "$IPIP_DB" ] && [ ! -e "$INSTALLED_IPIP_DB" ] && [ -f "$PACKAGE_ROOT/geoip/ipip.ipdb" ]; then
  IPIP_DB=$PACKAGE_ROOT/geoip/ipip.ipdb
fi
if [ -n "$IPIP_DB" ] && [ ! -f "$IPIP_DB" ]; then
  echo "IPIP database does not exist: $IPIP_DB" >&2
  exit 2
fi

# Rollback restores a whole tree. A linked parent or a nested mount would
# let replacement reach data that the snapshot cannot restore.
check_runtime_paths() {
  for path in "$@"; do
    if [ -L "$path" ]; then
      echo "Cannot safely replace linked runtime path: $path" >&2
      exit 1
    fi
  done
}
check_runtime_paths "$INSTALLED_IPIP_DB" "$PREFIX" "$PREFIX/bin" "$PREFIX/web" "$PREFIX/web/dist" \
  "$PREFIX/rules" "$PREFIX/rules/builtin" "$PREFIX/downloads" "$PREFIX/scripts"
if [ "$ENABLE_BUILTIN" -eq 1 ]; then
  check_runtime_paths "$PREFIX/agent" "$PREFIX/agent/bin" "$PREFIX/agent/libexec" \
    "$PREFIX/templates" "$PREFIX/templates/web" "$PREFIX/templates/web/services"
fi
if [ -r /proc/self/mountinfo ] && ! awk -v root="$PREFIX" '$5 == root || index($5, root "/") == 1 { exit 1 }' /proc/self/mountinfo; then
  echo "Cannot safely restore a mounted runtime tree: $PREFIX" >&2
  exit 1
fi

HOST_IP=$(honeynet_detect_host_ip)
HOST_URL=$(honeynet_format_url_host "${HOST_IP:-127.0.0.1}")
if [ -z "$PUBLIC_URL" ]; then
  PUBLIC_SCHEME=http
  [ "$CONSOLE_TLS_ENABLED" -eq 0 ] || PUBLIC_SCHEME=https
  case "$LISTEN_PORT" in
    80|443) PUBLIC_URL=$PUBLIC_SCHEME://$HOST_URL ;;
    *) PUBLIC_URL=$PUBLIC_SCHEME://$HOST_URL:$LISTEN_PORT ;;
  esac
fi
case "$PUBLIC_URL" in http://*|https://*) ;; *) echo "--public-url must use http:// or https://" >&2; exit 2 ;; esac
if [ "$CONSOLE_TLS_ENABLED" -eq 1 ]; then
  case "$PUBLIC_URL" in https://*) ;; *) echo "--public-url must use https:// when --console-tls is enabled" >&2; exit 2 ;; esac
fi
PUBLIC_HOST=$(honeynet_url_host "$PUBLIC_URL") || { echo "Invalid --public-url; bracket IPv6 hosts, for example http://[2001:db8::10]:8080" >&2; exit 2; }
if [ -z "$AGENT_PUBLIC_URL" ]; then
  AGENT_PUBLIC_HOST=$(honeynet_format_url_host "${PUBLIC_HOST:-${HOST_IP:-127.0.0.1}}")
  AGENT_PUBLIC_URL=https://$AGENT_PUBLIC_HOST:$AGENT_PORT
fi
case "$AGENT_PUBLIC_URL" in https://*) ;; *) echo "--agent-public-url must use https://" >&2; exit 2 ;; esac
AGENT_HOST=$(honeynet_url_host "$AGENT_PUBLIC_URL") || { echo "Invalid --agent-public-url; bracket IPv6 hosts, for example https://[2001:db8::10]:8443" >&2; exit 2; }

CONSOLE_PROBE_HOST=$(honeynet_probe_host "$LISTEN_HOST")
AGENT_PROBE_HOST=$(honeynet_probe_host "$AGENT_LISTEN_HOST")
CONSOLE_PROBE_SCHEME=http
[ "$CONSOLE_TLS_ENABLED" -eq 0 ] || CONSOLE_PROBE_SCHEME=https
CONSOLE_PROBE_URL=$CONSOLE_PROBE_SCHEME://$(honeynet_format_url_host "$CONSOLE_PROBE_HOST"):$LISTEN_PORT
AGENT_PROBE_URL=https://$(honeynet_format_url_host "$AGENT_PROBE_HOST"):$AGENT_PORT

NEW_CONFIG=0
GENERATED_PASSWORD=0
if [ ! -f "$CONFIG_PATH" ]; then
  if [ -z "$MYSQL_DSN" ]; then
    echo "--mysql-dsn is required for the first installation." >&2
    exit 2
  fi
  if [ -e "$BOOTSTRAP" ] || [ -L "$BOOTSTRAP" ]; then
    read_bootstrap || { echo "Invalid or unsafe first-install recovery file: $BOOTSTRAP" >&2; exit 1; }
    echo "Reusing protected credentials from the previous first start." >&2
  fi
  if [ -z "$ADMIN_PASSWORD" ]; then
    ADMIN_PASSWORD=$(random_hex)
    GENERATED_PASSWORD=1
  fi
  [ -n "$JWT_SECRET" ] || JWT_SECRET=$(random_hex)
  [ -n "$BUILTIN_TOKEN" ] || BUILTIN_TOKEN=$(random_hex)
  case "$ADMIN_USER$ADMIN_PASSWORD$JWT_SECRET$BUILTIN_TOKEN" in
    *'
'*) echo "First-install credentials must be single-line values." >&2; exit 2 ;;
  esac
  NEW_CONFIG=1
fi

if ! getent group honeynet >/dev/null 2>&1; then
  groupadd --system honeynet
fi
if ! id honeynet >/dev/null 2>&1; then
  useradd --system --gid honeynet --home-dir "$PREFIX" --shell /sbin/nologin honeynet
fi

# Phase 2: preflight passed; load and persist ledger.
load_install_state
mark_phase preflight completed

# Phases 3 & 4: mandatory fail-closed pre-upgrade migration check and verified
# database+PKI backup BEFORE staging binaries or starting new honeynet-server.
verify_pre_upgrade_check() { [ "$PRE_UPGRADE_CHECK_OK" -eq 1 ]; }
apply_pre_upgrade_check() {
  if [ ! -x "$PRE_UPGRADE_CHECK_SCRIPT" ]; then
    echo "Mandatory pre-upgrade migration check script missing or not executable: $PRE_UPGRADE_CHECK_SCRIPT" >&2
    exit 1
  fi
  upgrade_dsn=$MYSQL_DSN
  if [ -z "$upgrade_dsn" ]; then
    upgrade_dsn=$(yaml_scalar_from_config database dsn "$CONFIG_PATH")
  fi
  if [ -z "$upgrade_dsn" ]; then
    echo "Pre-upgrade migration check failed: unable to determine database DSN from $CONFIG_PATH" >&2
    exit 1
  fi
  if parse_mysql_dsn "$upgrade_dsn"; then
    if [ "$DB_PROTO" = tcp ]; then
      check_out=$(
        if [ -n "$DB_PASS" ]; then
          MYSQL_PWD="$DB_PASS" "$PRE_UPGRADE_CHECK_SCRIPT" mysql -h "$DB_HOST" ${DB_PORT:+-P "$DB_PORT"} -u "$DB_USER" "$DB_NAME"
        else
          "$PRE_UPGRADE_CHECK_SCRIPT" mysql -h "$DB_HOST" ${DB_PORT:+-P "$DB_PORT"} -u "$DB_USER" "$DB_NAME"
        fi
      ) || {
        echo "Pre-upgrade migration check blocked upgrade; no binaries were staged or services stopped." >&2
        exit 1
      }
    else
      check_out=$(
        if [ -n "$DB_PASS" ]; then
          MYSQL_PWD="$DB_PASS" "$PRE_UPGRADE_CHECK_SCRIPT" mysql --protocol=SOCKET --socket="${DB_SOCKET:-/run/mysqld/mysqld.sock}" -u "$DB_USER" "$DB_NAME"
        else
          "$PRE_UPGRADE_CHECK_SCRIPT" mysql --protocol=SOCKET --socket="${DB_SOCKET:-/run/mysqld/mysqld.sock}" -u "$DB_USER" "$DB_NAME"
        fi
      ) || {
        echo "Pre-upgrade migration check blocked upgrade; no binaries were staged or services stopped." >&2
        exit 1
      }
    fi
  else
    fallback_db=${upgrade_dsn%%\?*}
    if [ -z "$fallback_db" ]; then
      echo "Pre-upgrade migration check failed: empty fallback database name." >&2
      exit 1
    fi
    check_out=$("$PRE_UPGRADE_CHECK_SCRIPT" mysql --database="$fallback_db") || {
      echo "Pre-upgrade migration check blocked upgrade; no binaries were staged or services stopped." >&2
      exit 1
    }
  fi
  if printf '%s\n' "$check_out" | awk -F '\t' '$1 == "BLOCK" { found=1 } END { exit !found }'; then
    printf '%s\n' "$check_out" >&2
    echo "Pre-upgrade migration check returned BLOCK; aborting upgrade before staging binaries." >&2
    exit 1
  fi
  PRE_UPGRADE_CHECK_OK=1
}

verify_pre_upgrade_backup() { [ "$PRE_UPGRADE_BACKUP_OK" -eq 1 ] && [ -n "$LAST_BACKUP_SNAPSHOT" ]; }
portable_snapshot_name() {
  if command -v date >/dev/null 2>&1; then
    ts=$(date -u '+honeynet-%Y%m%dT%H%M%S%6NZ')
    case "$ts" in
      honeynet-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z)
        printf '%s' "$ts"
        return 0
        ;;
    esac
    date -u '+honeynet-%Y%m%dT%H%M%S000000Z'
    return 0
  fi
  return 1
}
emit_sanitized_stderr() {
  err_path=$1
  err_label=${2:-stderr}
  [ -f "$err_path" ] && [ -s "$err_path" ] || return 0
  err_count=0
  while IFS= read -r err_line && [ "$err_count" -lt 20 ]; do
    err_line=$(printf '%s' "$err_line" | tr -d '\r' | tr -cd '[:print:]')
    [ -n "$err_line" ] || continue
    if [ -n "${DB_PASS:-}" ]; then
      err_line=$(printf '%s' "$err_line" | awk -v secret="$DB_PASS" '{
        idx = index($0, secret)
        while (idx > 0) {
          $0 = substr($0, 1, idx - 1) "[REDACTED]" substr($0, idx + length(secret))
          idx = index($0, secret)
        }
        print
      }')
    fi
    err_line=$(printf '%s' "$err_line" | sed -E \
      -e 's/([Mm][Yy][Ss][Qq][Ll]_[Pp][Ww][Dd]=)[^[:space:]]+/\1[REDACTED]/g' \
      -e 's/([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd][[:space:]]*[:=][[:space:]]*)[^[:space:]",;]+/\1[REDACTED]/g' \
      -e 's/([Pp][Aa][Ss][Ss][Ww][Dd][[:space:]]*[:=][[:space:]]*)[^[:space:]",;]+/\1[REDACTED]/g' \
      -e 's/([Ii][Dd][Ee][Nn][Tt][Ii][Ff][Ii][Ee][Dd] [Bb][Yy][[:space:]]+)('\''[^'\'']*'\''|"[^"]*"|[^[:space:];]+)/\1[REDACTED]/g' | cut -c1-240)
    printf 'Honeynet backup: %s: %s\n' "$err_label" "$err_line" >&2
    err_count=$((err_count + 1))
  done < "$err_path"
}

prune_stale_backup_dirs() {
  store_dir=$1
  for stale_entry in "$store_dir"/.partial.*; do
    [ -d "$stale_entry" ] && [ ! -L "$stale_entry" ] || continue
    case "$(stat -c '%u:%a' "$stale_entry" 2>/dev/null || true)" in
      0:700*) ;;
      *) continue ;;
    esac
    if [ -r /proc/self/mountinfo ] && ! awk -v root="$stale_entry" '$5 == root || index($5, root "/") == 1 { exit 1 }' /proc/self/mountinfo; then
      continue
    fi
    rm -rf -- "$stale_entry"
  done
}

rotate_portable_snapshots() {
  store_dir=$1
  keep_limit=7
  newest_created=$2
  list_file=$(mktemp "$store_dir/.rotate.XXXXXX")
  for cand in "$store_dir"/honeynet-*; do
    [ -d "$cand" ] && [ ! -L "$cand" ] || continue
    cand_name=${cand##*/}
    case "$cand_name" in
      honeynet-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z) ;;
      *) continue ;;
    esac
    printf '%s\n' "$cand" >> "$list_file"
  done
  count=0
  if [ -s "$list_file" ]; then
    sort -r "$list_file" > "${list_file}.sorted"
    while IFS= read -r cand; do
      cand_name=${cand##*/}
      [ -f "$cand/SNAPSHOT" ] && [ -f "$cand/mysql.sql.gz" ] && [ -f "$cand/state.tar.gz" ] && [ -f "$cand/SHA256SUMS" ] || continue
      [ ! -L "$cand/SNAPSHOT" ] && [ ! -L "$cand/mysql.sql.gz" ] && [ ! -L "$cand/state.tar.gz" ] && [ ! -L "$cand/SHA256SUMS" ] || continue
      marker=$(cat "$cand/SNAPSHOT" 2>/dev/null || true)
      case "$marker" in
        "honeynet-native-v1 $cand_name"|"honeynet-portable-v1 $cand_name") ;;
        *) continue ;;
      esac
      (CDPATH= cd -- "$cand" && sha256sum -c SHA256SUMS >/dev/null 2>&1) || continue
      count=$((count + 1))
      [ "$count" -gt "$keep_limit" ] || continue
      case "$cand" in
        "$newest_created") continue ;;
      esac
      if [ "$(printf '%s\n%s\n' "$cand" "$newest_created" | sort | sed -n '1p')" != "$cand" ]; then
        continue
      fi
      rm -f -- "$cand/SNAPSHOT" "$cand/mysql.sql.gz" "$cand/state.tar.gz" "$cand/SHA256SUMS"
      rmdir -- "$cand" 2>/dev/null || true
    done < "${list_file}.sorted"
  fi
  rm -f -- "$list_file" "${list_file}.sorted"
}

run_portable_mysqldump() {
  if [ "$DB_PROTO" = tcp ]; then
    if [ -n "$DB_PASS" ]; then
      MYSQL_PWD="$DB_PASS" mysqldump --single-transaction --quick --skip-lock-tables --no-tablespaces \
        --routines --events --triggers --set-gtid-purged=OFF --hex-blob --default-character-set=utf8mb4 \
        --max-allowed-packet=128M --skip-column-statistics --skip-comments --order-by-primary \
        -h "$DB_HOST" ${DB_PORT:+-P "$DB_PORT"} -u "$DB_USER" --databases "$DB_NAME"
    else
      mysqldump --single-transaction --quick --skip-lock-tables --no-tablespaces \
        --routines --events --triggers --set-gtid-purged=OFF --hex-blob --default-character-set=utf8mb4 \
        --max-allowed-packet=128M --skip-column-statistics --skip-comments --order-by-primary \
        -h "$DB_HOST" ${DB_PORT:+-P "$DB_PORT"} -u "$DB_USER" --databases "$DB_NAME"
    fi
  else
    db_sock=${DB_SOCKET:-/run/mysqld/mysqld.sock}
    if [ -n "$DB_PASS" ]; then
      MYSQL_PWD="$DB_PASS" mysqldump --single-transaction --quick --skip-lock-tables --no-tablespaces \
        --routines --events --triggers --set-gtid-purged=OFF --hex-blob --default-character-set=utf8mb4 \
        --max-allowed-packet=128M --skip-column-statistics --skip-comments --order-by-primary \
        --protocol=SOCKET --socket="$db_sock" -u "$DB_USER" --databases "$DB_NAME"
    else
      mysqldump --single-transaction --quick --skip-lock-tables --no-tablespaces \
        --routines --events --triggers --set-gtid-purged=OFF --hex-blob --default-character-set=utf8mb4 \
        --max-allowed-packet=128M --skip-column-statistics --skip-comments --order-by-primary \
        --protocol=SOCKET --socket="$db_sock" -u "$DB_USER" --databases "$DB_NAME"
    fi
  fi
}

apply_portable_pre_upgrade_backup() {
  for tool in mysqldump gzip tar sha256sum df du; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "Portable pre-upgrade backup requires '$tool'; aborting upgrade before staging binaries." >&2
      exit 1
    fi
  done
  case "$DB_NAME" in
    ''|*[!A-Za-z0-9_\$-]*)
      echo "Portable pre-upgrade backup rejected invalid database name." >&2
      exit 1
      ;;
  esac
  old_umask=$(umask)
  umask 077
  snapshot_name=$(portable_snapshot_name) || {
    echo "Portable pre-upgrade backup requires 'date' to generate snapshot name; aborting upgrade." >&2
    exit 1
  }
  install -d -m 0700 -o root -g root "$BACKUP_STORE"
  lock_held=0
  if command -v flock >/dev/null 2>&1; then
    exec 9<"$BACKUP_STORE"
    if ! flock -n 9; then
      echo "Another backup or verification is running on $BACKUP_STORE; aborting upgrade." >&2
      exit 1
    fi
    lock_held=1
    prune_stale_backup_dirs "$BACKUP_STORE"
  fi
  base_ts=${snapshot_name%??????Z}
  seq_no=0
  while [ -e "$BACKUP_STORE/$snapshot_name" ] || [ -L "$BACKUP_STORE/$snapshot_name" ]; do
    seq_no=$((seq_no + 1))
    [ "$seq_no" -le 999999 ] || {
      echo "Unable to allocate unique portable snapshot name under $BACKUP_STORE; aborting upgrade." >&2
      exit 1
    }
    snapshot_name=$(printf '%s%06dZ' "$base_ts" "$seq_no")
  done
  backup_vault_dir=$(yaml_scalar_from_config vault dir "$CONFIG_PATH")
  [ -n "$backup_vault_dir" ] || backup_vault_dir=$VAULT_DIR
  backup_vault_key=$backup_vault_dir/master.key
  included_vault_key=0
  set --
  [ ! -e "$CONFIG_DIR" ] || set -- "$@" "${CONFIG_DIR#/}"
  [ ! -e "$PKI_DIR" ] || set -- "$@" "${PKI_DIR#/}"
  if [ -e "$backup_vault_key" ] || [ -L "$backup_vault_key" ]; then
    if [ ! -f "$backup_vault_key" ] || [ -L "$backup_vault_key" ] || [ ! -s "$backup_vault_key" ]; then
      echo "Portable pre-upgrade backup found invalid vault master key: $backup_vault_key" >&2
      exit 1
    fi
    set -- "$@" "${backup_vault_key#/}"
    included_vault_key=1
  elif [ -d "$backup_vault_dir" ] && [ -n "$(find "$backup_vault_dir" -mindepth 1 -maxdepth 1 -type d -name '[0-9a-f][0-9a-f]' -print -quit)" ]; then
    echo "Portable pre-upgrade backup aborted: vault blobs exist in $backup_vault_dir without master.key" >&2
    exit 1
  fi
  # Include top-level vault metadata files without copying giant blob trees.
  if [ -d "$backup_vault_dir" ]; then
    for vf in "$backup_vault_dir"/*.json "$backup_vault_dir"/*.meta "$backup_vault_dir"/*.yaml; do
      [ -f "$vf" ] && [ ! -L "$vf" ] && set -- "$@" "${vf#/}"
    done
  fi
  [ ! -e "$SERVER_UNIT" ] || set -- "$@" "${SERVER_UNIT#/}"
  if [ -e "$AGENT_CONFIG" ] || [ -L "$AGENT_CONFIG" ]; then
    [ ! -e "$AGENT_UNIT" ] || set -- "$@" "${AGENT_UNIT#/}"
    if [ -d "$AGENT_STATE/pki" ] && [ ! -L "$AGENT_STATE/pki" ]; then
      set -- "$@" "${AGENT_STATE#/}/pki"
    fi
    for dropin_dir in "${SERVER_UNIT}.d" "${AGENT_UNIT}.d"; do
      if [ -d "$dropin_dir" ] && [ ! -L "$dropin_dir" ]; then
        set -- "$@" "${dropin_dir#/}"
      fi
    done
  elif [ -d "${SERVER_UNIT}.d" ] && [ ! -L "${SERVER_UNIT}.d" ]; then
    set -- "$@" "${SERVER_UNIT#/}.d"
  fi
  [ "$#" -gt 0 ] || {
    echo "Portable pre-upgrade state archive has no input paths; aborting upgrade." >&2
    exit 1
  }
  state_kib=0
  for rel in "$@"; do
    entry_kib=$(du -sk "/$rel" 2>/dev/null | awk 'END { print $1 }')
    case "$entry_kib" in ''|*[!0-9]*) entry_kib=0 ;; esac
    state_kib=$((state_kib + entry_kib))
  done
  db_kib=0
  if command -v mysql >/dev/null 2>&1; then
    if [ "$DB_PROTO" = tcp ]; then
      queried_kib=$(
        if [ -n "$DB_PASS" ]; then
          MYSQL_PWD="$DB_PASS" mysql --batch --skip-column-names -h "$DB_HOST" ${DB_PORT:+-P "$DB_PORT"} -u "$DB_USER" \
            --execute="SELECT COALESCE(CEIL(SUM(data_length+index_length)/1024),0) FROM information_schema.tables WHERE table_schema='$DB_NAME'" 2>/dev/null
        else
          mysql --batch --skip-column-names -h "$DB_HOST" ${DB_PORT:+-P "$DB_PORT"} -u "$DB_USER" \
            --execute="SELECT COALESCE(CEIL(SUM(data_length+index_length)/1024),0) FROM information_schema.tables WHERE table_schema='$DB_NAME'" 2>/dev/null
        fi
      ) || queried_kib=0
    else
      db_sock=${DB_SOCKET:-/run/mysqld/mysqld.sock}
      queried_kib=$(
        if [ -n "$DB_PASS" ]; then
          MYSQL_PWD="$DB_PASS" mysql --batch --skip-column-names --protocol=SOCKET --socket="$db_sock" -u "$DB_USER" \
            --execute="SELECT COALESCE(CEIL(SUM(data_length+index_length)/1024),0) FROM information_schema.tables WHERE table_schema='$DB_NAME'" 2>/dev/null
        else
          mysql --batch --skip-column-names --protocol=SOCKET --socket="$db_sock" -u "$DB_USER" \
            --execute="SELECT COALESCE(CEIL(SUM(data_length+index_length)/1024),0) FROM information_schema.tables WHERE table_schema='$DB_NAME'" 2>/dev/null
        fi
      ) || queried_kib=0
    fi
    case "$queried_kib" in ''|*[!0-9]*) db_kib=0 ;; *) db_kib=$queried_kib ;; esac
  fi
  portable_free_kib=$(df -Pk "$BACKUP_STORE" | awk 'END { print $4 }')
  case "$portable_free_kib" in
    ''|*[!0-9]*)
      echo "Portable pre-upgrade backup failed: unable to determine free space for $BACKUP_STORE." >&2
      exit 1
      ;;
  esac
  needed_kib=$((2 * (db_kib + state_kib) + 262144))
  if [ "$portable_free_kib" -le "$needed_kib" ]; then
    echo "Portable pre-upgrade backup aborted: insufficient free space in $BACKUP_STORE (${portable_free_kib} KiB free, need > ${needed_kib} KiB)." >&2
    exit 1
  fi
  stage=$(mktemp -d "$BACKUP_STORE/.partial.XXXXXX")
  chmod 0700 "$stage"
  dump_rc_file=$stage/.dump.rc
  dump_err_file=$stage/.dump.err
  (
    if run_portable_mysqldump 2>"$dump_err_file"; then
      echo 0 > "$dump_rc_file"
    else
      echo $? > "$dump_rc_file"
    fi
  ) | gzip -1 > "$stage/mysql.sql.gz"
  gzip_rc=$?
  dump_rc=$(cat "$dump_rc_file" 2>/dev/null || echo 1)
  rm -f -- "$dump_rc_file"
  if [ "$dump_rc" -ne 0 ] || [ "$gzip_rc" -ne 0 ]; then
    emit_sanitized_stderr "$dump_err_file" "mysqldump stderr"
    rm -rf -- "$stage"
    echo "Portable pre-upgrade mysqldump failed; aborting upgrade before staging binaries." >&2
    exit 1
  fi
  rm -f -- "$dump_err_file"
  if ! gzip -dc "$stage/mysql.sql.gz" | awk '
    /^CREATE TABLE `(users|nodes|pot_instances|events|alerts)` / {
      if (!($3 in core)) { core[$3] = 1; n_core++ }
    }
    /^CREATE TABLE `(operation_followups|coverage_scopes|incidents|incident_alerts|asset_markers|asset_marker_hits)` / {
      if (!($3 in ops)) { ops[$3] = 1; n_ops++ }
    }
    /^CREATE TABLE `(attack_episodes|attacker_dossiers|web_bundles|response_leases|action_proposals|delegation_tokens|server_instances|server_leases|server_command_outboxes|console_broadcast_logs)` / {
      if (!($3 in v11)) { v11[$3] = 1; n_v11++ }
    }
    /^CREATE TABLE `(dark_ip_leases|bgp_peers|network_domains|canary_breadcrumbs|response_policies)` / {
      if (!($3 in steering)) { steering[$3] = 1; n_steering++ }
    }
    /^CREATE TABLE `(security_reports|report_schedules)` / {
      if (!($3 in reports)) { reports[$3] = 1; n_reports++ }
    }
    NF { last = $0 }
    END {
      if (n_core != 5) exit 1
      if (n_ops > 0 && n_ops != 6) exit 1
      if (n_v11 > 0 && n_v11 != 10) exit 1
      if (n_steering > 0 && n_steering != 5) exit 1
      if (n_reports > 0 && n_reports != 2) exit 1
      if (last !~ / SET SQL_NOTES=@OLD_SQL_NOTES /) exit 1
    }
  '; then
    rm -rf -- "$stage"
    echo "Portable pre-upgrade snapshot validation failed: missing core tables or dump footer." >&2
    exit 1
  fi
  if ! tar -C / -czf "$stage/state.tar.gz" -- "$@"; then
    rm -rf -- "$stage"
    echo "Portable pre-upgrade state archive failed; aborting upgrade before staging binaries." >&2
    exit 1
  fi
  if ! printf 'honeynet-portable-v1 %s\n' "$snapshot_name" > "$stage/SNAPSHOT" || \
     ! (CDPATH= cd -- "$stage" && sha256sum SNAPSHOT mysql.sql.gz state.tar.gz > SHA256SUMS) || \
     ! chmod 0600 "$stage/SNAPSHOT" "$stage/mysql.sql.gz" "$stage/state.tar.gz" "$stage/SHA256SUMS"; then
    rm -rf -- "$stage"
    echo "Portable pre-upgrade snapshot metadata generation failed; aborting upgrade." >&2
    exit 1
  fi
  if ! (CDPATH= cd -- "$stage" && sha256sum -c SHA256SUMS >/dev/null) || \
     ! gzip -t "$stage/mysql.sql.gz" || \
     ! tar -tzf "$stage/state.tar.gz" >/dev/null; then
    rm -rf -- "$stage"
    echo "Portable pre-upgrade snapshot verification failed; aborting upgrade before staging binaries." >&2
    exit 1
  fi
  if [ "$included_vault_key" -eq 1 ] && ! tar -tzf "$stage/state.tar.gz" | grep -Fq 'vault/master.key'; then
    rm -rf -- "$stage"
    echo "Portable pre-upgrade snapshot verification failed: missing vault/master.key" >&2
    exit 1
  fi
  snapshot_dest=$BACKUP_STORE/$snapshot_name
  if [ -e "$snapshot_dest" ] || [ -L "$snapshot_dest" ] || ! mv "$stage" "$snapshot_dest"; then
    rm -rf -- "$stage"
    echo "Failed to finalize portable pre-upgrade snapshot $snapshot_dest; aborting upgrade." >&2
    exit 1
  fi
  rotate_portable_snapshots "$BACKUP_STORE" "$snapshot_dest"
  [ "$lock_held" -eq 0 ] || exec 9<&-
  umask "$old_umask"
  LAST_BACKUP_SNAPSHOT=$snapshot_name
  PRE_UPGRADE_BACKUP_OK=1
}
apply_pre_upgrade_backup() {
  upgrade_dsn=$MYSQL_DSN
  if [ -z "$upgrade_dsn" ]; then
    upgrade_dsn=$(yaml_scalar_from_config database dsn "$CONFIG_PATH")
  fi
  if [ -z "$upgrade_dsn" ]; then
    echo "Pre-upgrade backup failed: unable to determine database DSN from $CONFIG_PATH" >&2
    exit 1
  fi
  use_native_backup=0
  if [ -x "$BACKUP_SCRIPT" ] && [ -x "$VERIFY_BACKUP_SCRIPT" ]; then
    if ! parse_mysql_dsn "$upgrade_dsn"; then
      use_native_backup=1
    elif [ "$DB_PROTO" = unix ] && \
         [ "${DB_SOCKET:-/run/mysqld/mysqld.sock}" = /run/mysqld/mysqld.sock ] && \
         { [ "$ENABLE_BUILTIN" -eq 0 ] || [ -f "$AGENT_CONFIG" ]; }; then
      use_native_backup=1
    fi
  elif ! parse_mysql_dsn "$upgrade_dsn"; then
    echo "Mandatory pre-upgrade backup scripts missing or not executable: $BACKUP_SCRIPT / $VERIFY_BACKUP_SCRIPT" >&2
    exit 1
  fi

  if [ "$use_native_backup" -eq 1 ]; then
    backup_out=$("$BACKUP_SCRIPT") || {
      echo "Mandatory pre-upgrade backup failed; aborting upgrade before staging binaries." >&2
      exit 1
    }
    snapshot_name=$(printf '%s\n' "$backup_out" | awk '$1 == "PASS" && $2 == "backup" { print $3; exit }')
    case "$snapshot_name" in
      honeynet-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]Z) ;;
      *)
        echo "Mandatory pre-upgrade backup did not return a valid snapshot name; aborting upgrade." >&2
        exit 1
        ;;
    esac
    if ! "$VERIFY_BACKUP_SCRIPT" --check-only "$snapshot_name"; then
      echo "Mandatory pre-upgrade backup verification failed for $snapshot_name; aborting upgrade before staging binaries." >&2
      exit 1
    fi
    LAST_BACKUP_SNAPSHOT=$snapshot_name
    PRE_UPGRADE_BACKUP_OK=1
  else
    apply_portable_pre_upgrade_backup
  fi
}

if [ "$NEW_CONFIG" -eq 0 ]; then
  # Always execute migration check and backup on every upgrade run rather than
  # trusting a prior release's ledger entry.
  apply_pre_upgrade_check
  verify_pre_upgrade_check || exit 1
  mark_phase pre-upgrade-check completed

  apply_pre_upgrade_backup
  verify_pre_upgrade_backup || exit 1
  mark_phase pre-upgrade-backup completed
else
  mark_phase pre-upgrade-check skipped
  mark_phase pre-upgrade-backup skipped
fi

# Phase 5: clickhouse-runtime
# Bring the independent analytics engine up before interrupting an existing
# Server installation. A ClickHouse bootstrap failure therefore leaves the
# currently installed Server running and available for diagnosis. Stage these
# assets under /opt first so Compose never keeps bind mounts into a temporary
# release extraction directory that an administrator may remove after install.
if [ "$ENABLE_CLICKHOUSE" -eq 1 ]; then
  CLICKHOUSE_BACKUP=$(mktemp -d /var/tmp/honeynet-clickhouse-upgrade.XXXXXX)
  if [ "$RESOLVED_CLICKHOUSE_MODE" = docker ] && docker ps -q \
    --filter label=com.docker.compose.project=honeynet-analytics \
    --filter label=com.docker.compose.service=clickhouse | grep -q .; then
    CLICKHOUSE_PREVIOUSLY_RUNNING=1
  fi
  restore_clickhouse_install() {
    [ -d "$CLICKHOUSE_BACKUP" ] || return 0
    if [ "$RESOLVED_CLICKHOUSE_MODE" = docker ] && [ -f "$PREFIX/deploy/clickhouse/compose.yaml" ] && [ -f /etc/honeynet/clickhouse.env ]; then
      COMPOSE_PROJECT_NAME=honeynet-analytics docker compose --env-file /etc/honeynet/clickhouse.env -f "$PREFIX/deploy/clickhouse/compose.yaml" down --remove-orphans >&2 || true
    fi
    rm -rf "$PREFIX/deploy/clickhouse" "$PREFIX/migrations/clickhouse"
    for clickhouse_script in install-clickhouse.sh migrate-clickhouse.sh smoke-clickhouse.sh uninstall-clickhouse.sh; do
      rm -f "$PREFIX/scripts/$clickhouse_script"
    done
    [ "$CLICKHOUSE_HAD_DEPLOY" -eq 0 ] || cp -R "$CLICKHOUSE_BACKUP/deploy-clickhouse" "$PREFIX/deploy/clickhouse"
    [ "$CLICKHOUSE_HAD_MIGRATIONS" -eq 0 ] || cp -R "$CLICKHOUSE_BACKUP/migrations-clickhouse" "$PREFIX/migrations/clickhouse"
    if [ -d "$CLICKHOUSE_BACKUP/scripts" ]; then
      install -d -m 0755 "$PREFIX/scripts"
      cp -R "$CLICKHOUSE_BACKUP/scripts/." "$PREFIX/scripts/"
    fi
    if [ "$CLICKHOUSE_ENV_EXISTED" -eq 1 ]; then
      install -d -m 0750 -o root -g honeynet /etc/honeynet
      cp -a "$CLICKHOUSE_BACKUP/clickhouse.env" /etc/honeynet/clickhouse.env
    else
      rm -f /etc/honeynet/clickhouse.env
    fi
    if [ "$ANALYTICS_CONFIG_EXISTED" -eq 1 ]; then
      install -d -m 0750 -o root -g honeynet /etc/honeynet
      cp -a "$CLICKHOUSE_BACKUP/analytics.yaml" /etc/honeynet/analytics.yaml
    else
      rm -f /etc/honeynet/analytics.yaml
    fi
    if [ "$RESOLVED_CLICKHOUSE_MODE" = docker ] && [ "$CLICKHOUSE_PREVIOUSLY_RUNNING" -eq 1 ] && [ -f /etc/honeynet/clickhouse.env ] && [ -f "$PREFIX/deploy/clickhouse/compose.yaml" ]; then
      COMPOSE_PROJECT_NAME=honeynet-analytics docker compose --env-file /etc/honeynet/clickhouse.env -f "$PREFIX/deploy/clickhouse/compose.yaml" up -d >&2 || true
    fi
  }
  rollback_clickhouse_assets() {
    status=$?
    trap - EXIT INT TERM HUP
    echo "ClickHouse upgrade failed; restoring the previously installed analytics deployment." >&2
    restore_clickhouse_install
    rm -rf "$CLICKHOUSE_BACKUP"
    exit "$status"
  }
  if [ -d "$PREFIX/deploy/clickhouse" ]; then
    CLICKHOUSE_HAD_DEPLOY=1
    cp -R "$PREFIX/deploy/clickhouse" "$CLICKHOUSE_BACKUP/deploy-clickhouse"
  fi
  if [ -d "$PREFIX/migrations/clickhouse" ]; then
    CLICKHOUSE_HAD_MIGRATIONS=1
    cp -R "$PREFIX/migrations/clickhouse" "$CLICKHOUSE_BACKUP/migrations-clickhouse"
  fi
  install -d -m 0700 "$CLICKHOUSE_BACKUP/scripts"
  for clickhouse_script in install-clickhouse.sh migrate-clickhouse.sh smoke-clickhouse.sh uninstall-clickhouse.sh; do
    [ ! -f "$PREFIX/scripts/$clickhouse_script" ] || cp "$PREFIX/scripts/$clickhouse_script" "$CLICKHOUSE_BACKUP/scripts/$clickhouse_script"
  done
  if [ -f /etc/honeynet/clickhouse.env ]; then
    CLICKHOUSE_ENV_EXISTED=1
    cp -a /etc/honeynet/clickhouse.env "$CLICKHOUSE_BACKUP/clickhouse.env"
  fi
  if [ -f /etc/honeynet/analytics.yaml ]; then
    ANALYTICS_CONFIG_EXISTED=1
    cp -a /etc/honeynet/analytics.yaml "$CLICKHOUSE_BACKUP/analytics.yaml"
  fi
  trap rollback_clickhouse_assets EXIT
  trap 'exit 1' INT TERM HUP
  install -d -m 0755 "$PREFIX/deploy/clickhouse/init" "$PREFIX/migrations/clickhouse" "$PREFIX/scripts"
  if [ -f "$PACKAGE_ROOT/deploy/clickhouse/compose.yaml" ]; then
    install -m 0644 "$PACKAGE_ROOT/deploy/clickhouse/compose.yaml" "$PREFIX/deploy/clickhouse/compose.yaml"
  fi
  install -m 0644 "$PACKAGE_ROOT/deploy/clickhouse/init/bootstrap.sh" "$PREFIX/deploy/clickhouse/init/bootstrap.sh"
  # Keep the installed migration directory an exact copy of the release. A
  # migration renamed or removed from a later release must not remain mounted
  # into ClickHouse and be executed accidentally during the next bootstrap.
  find "$PREFIX/migrations/clickhouse" -maxdepth 1 -type f -name '[0-9][0-9][0-9]_*.sql' -delete
  cp -R "$PACKAGE_ROOT/migrations/clickhouse/." "$PREFIX/migrations/clickhouse/"
  find "$PREFIX/migrations/clickhouse" -type f -exec chmod 0644 {} +
  for clickhouse_script in install-clickhouse.sh migrate-clickhouse.sh smoke-clickhouse.sh uninstall-clickhouse.sh; do
    install -m 0755 "$PACKAGE_ROOT/scripts/$clickhouse_script" "$PREFIX/scripts/$clickhouse_script"
  done
  "$PREFIX/scripts/install-clickhouse.sh" --clickhouse-mode "$RESOLVED_CLICKHOUSE_MODE"
  chown -R root:root "$PREFIX/deploy/clickhouse" "$PREFIX/migrations/clickhouse" "$PREFIX/scripts"
  # Keep the rollback handler active until the native snapshot is complete.
  mark_phase clickhouse-runtime completed
else
  mark_phase clickhouse-runtime skipped
fi

# Phase 6: stage-files
# Snapshot the working Server installation only after ClickHouse has passed its
# migration and write/read smoke. From this point onward any file-copy,
# configuration, systemd, startup, or health-check failure restores the old
# native Server/Agent tree and their previous running state.
INSTALL_BACKUP=$(mktemp -d /var/tmp/honeynet-server-upgrade.XXXXXX)
PREPARED=
abort_preparation() {
  status=$?
  trap - EXIT INT TERM HUP
  echo "Server preparation failed; native services were not stopped." >&2
  [ -z "$PREPARED" ] || rm -rf "$PREPARED"
  rm -rf "$INSTALL_BACKUP"
  if [ "$ENABLE_CLICKHOUSE" -eq 1 ]; then
    restore_clickhouse_install
    rm -rf "$CLICKHOUSE_BACKUP"
  fi
  exit "$status"
}
trap abort_preparation EXIT
trap 'exit 1' INT TERM HUP
PREFIX_EXISTED=0
SERVER_WAS_RUNNING=0
AGENT_WAS_RUNNING=0
SERVER_UNIT_EXISTED=0
AGENT_UNIT_EXISTED=0
SERVER_WAS_ENABLED=0
AGENT_WAS_ENABLED=0
CONFIG_EXISTED=0
AGENT_CONFIG_EXISTED=0
PKI_EXISTED=0
IPIP_EXISTED=0
THREAT_INTEL_ENV_EXISTED=0
THREAT_INTEL_STATE_EXISTED=0
LIBEXEC_EXISTED=0
BACKUP_UNIT_EXISTED=0
BACKUP_TIMER_EXISTED=0
VERIFY_BACKUP_UNIT_EXISTED=0
VERIFY_BACKUP_TIMER_EXISTED=0
BACKUP_TIMER_WAS_ENABLED=0
VERIFY_BACKUP_TIMER_WAS_ENABLED=0
BACKUP_TIMER_WAS_ACTIVE=0
VERIFY_BACKUP_TIMER_WAS_ACTIVE=0
BACKUP_TIMER_INSTALLED=0
VERIFY_BACKUP_TIMER_INSTALLED=0
if command -v df >/dev/null 2>&1 && command -v du >/dev/null 2>&1; then
  backup_needed_kib=0
  for snap_src in "$PREFIX" "$PKI_DIR" "$THREAT_INTEL_STATE" "$LIBEXEC_DIR"; do
    if [ -e "$snap_src" ]; then
      src_kib=$(du -sk "$snap_src" 2>/dev/null | awk 'END { print $1 }')
      case "$src_kib" in ''|*[!0-9]*) src_kib=0 ;; esac
      backup_needed_kib=$((backup_needed_kib + src_kib))
    fi
  done
  vartmp_free_kib=$(df -Pk /var/tmp | awk 'END { print $4 }')
  case "$vartmp_free_kib" in
    ''|*[!0-9]*) ;;
    *)
      if [ "$vartmp_free_kib" -le "$((backup_needed_kib + 65536))" ]; then
        echo "Insufficient free space in /var/tmp for rollback snapshot (${vartmp_free_kib} KiB free, need > $((backup_needed_kib + 65536)) KiB)." >&2
        exit 1
      fi
      ;;
  esac
fi
if [ -d "$PREFIX" ]; then
  PREFIX_EXISTED=1
  cp -a "$PREFIX" "$INSTALL_BACKUP/prefix"
fi
if [ -d "$LIBEXEC_DIR" ]; then
  LIBEXEC_EXISTED=1
  cp -a "$LIBEXEC_DIR" "$INSTALL_BACKUP/libexec"
fi
if [ -f /etc/systemd/system/honeynet-server.service ]; then
  SERVER_UNIT_EXISTED=1
  cp -a /etc/systemd/system/honeynet-server.service "$INSTALL_BACKUP/honeynet-server.service"
fi
if [ -f /etc/systemd/system/honeynet-backup.service ]; then
  BACKUP_UNIT_EXISTED=1
  cp -a /etc/systemd/system/honeynet-backup.service "$INSTALL_BACKUP/honeynet-backup.service"
fi
if [ -f /etc/systemd/system/honeynet-backup.timer ]; then
  BACKUP_TIMER_EXISTED=1
  cp -a /etc/systemd/system/honeynet-backup.timer "$INSTALL_BACKUP/honeynet-backup.timer"
  if systemctl is-enabled --quiet honeynet-backup.timer 2>/dev/null; then BACKUP_TIMER_WAS_ENABLED=1; fi
  if systemctl is-active --quiet honeynet-backup.timer 2>/dev/null; then BACKUP_TIMER_WAS_ACTIVE=1; fi
fi
if [ -f /etc/systemd/system/honeynet-verify-backup.service ]; then
  VERIFY_BACKUP_UNIT_EXISTED=1
  cp -a /etc/systemd/system/honeynet-verify-backup.service "$INSTALL_BACKUP/honeynet-verify-backup.service"
fi
if [ -f /etc/systemd/system/honeynet-verify-backup.timer ]; then
  VERIFY_BACKUP_TIMER_EXISTED=1
  cp -a /etc/systemd/system/honeynet-verify-backup.timer "$INSTALL_BACKUP/honeynet-verify-backup.timer"
  if systemctl is-enabled --quiet honeynet-verify-backup.timer 2>/dev/null; then VERIFY_BACKUP_TIMER_WAS_ENABLED=1; fi
  if systemctl is-active --quiet honeynet-verify-backup.timer 2>/dev/null; then VERIFY_BACKUP_TIMER_WAS_ACTIVE=1; fi
fi
if [ "$ENABLE_BUILTIN" -eq 1 ] && [ -f "$AGENT_UNIT" ]; then
  AGENT_UNIT_EXISTED=1
  cp -a "$AGENT_UNIT" "$INSTALL_BACKUP/honeynet-agent.service"
fi
if systemctl is-active --quiet honeynet-server.service 2>/dev/null; then SERVER_WAS_RUNNING=1; fi
if [ "$ENABLE_BUILTIN" -eq 1 ] || [ "$COLOCATED_BUILTIN_AGENT" -eq 1 ]; then
  if systemctl is-active --quiet honeynet-agent.service 2>/dev/null; then AGENT_WAS_RUNNING=1; fi
fi
if systemctl is-enabled --quiet honeynet-server.service 2>/dev/null; then SERVER_WAS_ENABLED=1; fi
if [ "$ENABLE_BUILTIN" -eq 1 ] && systemctl is-enabled --quiet honeynet-agent.service 2>/dev/null; then AGENT_WAS_ENABLED=1; fi
if [ -f "$CONFIG_PATH" ]; then
  CONFIG_EXISTED=1
  cp -a "$CONFIG_PATH" "$INSTALL_BACKUP/server.yaml"
fi
if [ "$ENABLE_BUILTIN" -eq 1 ] && [ -f "$AGENT_CONFIG" ]; then
  AGENT_CONFIG_EXISTED=1
  cp -a "$AGENT_CONFIG" "$INSTALL_BACKUP/builtin-agent.json"
fi
if [ -d "$PKI_DIR" ]; then
  PKI_EXISTED=1
  cp -a "$PKI_DIR" "$INSTALL_BACKUP/pki"
fi
if [ -f "$INSTALLED_IPIP_DB" ]; then
  IPIP_EXISTED=1
  cp -a "$INSTALLED_IPIP_DB" "$INSTALL_BACKUP/ipip.ipdb"
fi
if [ -f "$THREAT_INTEL_ENV" ]; then
  THREAT_INTEL_ENV_EXISTED=1
  cp -a "$THREAT_INTEL_ENV" "$INSTALL_BACKUP/threat-intelligence.env"
fi
if [ -d "$THREAT_INTEL_STATE" ]; then
  THREAT_INTEL_STATE_EXISTED=1
  cp -a "$THREAT_INTEL_STATE" "$INSTALL_BACKUP/threat-intelligence-state"
fi

# Keep the large payload outside the stop window. On upgrades, stage on
# the installed filesystem so normal cutover only renames these files.
stage_parent=$INSTALL_BACKUP
if [ "$PREFIX_EXISTED" -eq 1 ]; then stage_parent=$PREFIX; fi
PREPARED=$(mktemp -d "$stage_parent/.honeynet-assets.XXXXXX")
cp "$PACKAGE_ROOT/bin/honeynet-server" "$PREPARED/honeynet-server"
chmod 0755 "$PREPARED/honeynet-server"
cp -R "$PACKAGE_ROOT/web/dist" "$PREPARED/web-dist"
# cp applies the invoking user's umask when it creates files. Root commonly uses
# 0077 on hardened hosts, which would make the console unreadable by the
# unprivileged honeynet-server service and cause GET / to return 403.
find "$PREPARED/web-dist" -type d -exec chmod 0755 {} +
find "$PREPARED/web-dist" -type f -exec chmod 0644 {} +
cp -R "$PACKAGE_ROOT/rules/builtin" "$PREPARED/rules-builtin"
find "$PREPARED/rules-builtin" -type d -exec chmod 0755 {} +
find "$PREPARED/rules-builtin" -type f -exec chmod 0644 {} +
if [ "$ENABLE_BUILTIN" -eq 1 ]; then
  check_runtime_paths "$PACKAGE_ROOT/templates/web/services"
  cp -R "$PACKAGE_ROOT/templates/web/services" "$PREPARED/services"
fi
if [ -d "$PACKAGE_ROOT/downloads" ]; then
  # Releases contain flat, regular downloads. Never replace the directory
  # itself: additional operator-supplied files must survive an upgrade.
  check_runtime_paths "$PACKAGE_ROOT/downloads"
  cp -R "$PACKAGE_ROOT/downloads" "$PREPARED/downloads"
  if [ -n "$(find "$PREPARED/downloads" -mindepth 1 ! -type f -print -quit)" ]; then
    echo "Expected only regular files in the release downloads directory." >&2
    exit 1
  fi
  find "$PREPARED/downloads" -type f -exec chmod 0644 {} +
fi
chown -R root:root "$PREPARED"

rollback_server_install() {
  status=$?
  trap - EXIT INT TERM HUP
  echo "Honeynet Server installation failed; restoring the previous native runtime." >&2
  rm -rf "$PREPARED"
  if [ "$ENABLE_BUILTIN" -eq 1 ]; then systemctl stop honeynet-agent.service >/dev/null 2>&1 || true; fi
  systemctl stop honeynet-server.service >/dev/null 2>&1 || true
  if [ "$PREFIX_EXISTED" -eq 1 ] && [ -d "$INSTALL_BACKUP/prefix" ]; then
    rm -rf "$PREFIX"
    cp -a "$INSTALL_BACKUP/prefix" "$PREFIX"
  else
    rm -rf "$PREFIX"
  fi
  if [ "$LIBEXEC_EXISTED" -eq 1 ] && [ -d "$INSTALL_BACKUP/libexec" ]; then
    rm -rf "$LIBEXEC_DIR"
    cp -a "$INSTALL_BACKUP/libexec" "$LIBEXEC_DIR"
  else
    rm -rf "$LIBEXEC_DIR"
  fi
  if [ "$CONFIG_EXISTED" -eq 1 ]; then
    install -d -m 0750 -o root -g honeynet "$CONFIG_DIR"
    cp -a "$INSTALL_BACKUP/server.yaml" "$CONFIG_PATH"
  else
    rm -f "$CONFIG_PATH"
  fi
  if [ "$AGENT_CONFIG_EXISTED" -eq 1 ]; then
    install -d -m 0750 -o root -g honeynet "$CONFIG_DIR"
    cp -a "$INSTALL_BACKUP/builtin-agent.json" "$AGENT_CONFIG"
  elif [ "$ENABLE_BUILTIN" -eq 1 ]; then
    rm -f "$AGENT_CONFIG"
  fi
  if [ "$PKI_EXISTED" -eq 1 ]; then
    rm -rf "$PKI_DIR"
    cp -a "$INSTALL_BACKUP/pki" "$PKI_DIR"
  else
    rm -rf "$PKI_DIR"
  fi
  if [ "$IPIP_EXISTED" -eq 1 ]; then
    install -d -m 0755 "$(dirname "$INSTALLED_IPIP_DB")"
    cp -a "$INSTALL_BACKUP/ipip.ipdb" "$INSTALLED_IPIP_DB"
  else
    rm -f "$INSTALLED_IPIP_DB"
  fi
  if [ "$THREAT_INTEL_ENV_EXISTED" -eq 1 ]; then
    cp -a "$INSTALL_BACKUP/threat-intelligence.env" "$THREAT_INTEL_ENV"
  else
    rm -f "$THREAT_INTEL_ENV"
  fi
  if [ "$THREAT_INTEL_STATE_EXISTED" -eq 1 ]; then
    rm -rf "$THREAT_INTEL_STATE"
    cp -a "$INSTALL_BACKUP/threat-intelligence-state" "$THREAT_INTEL_STATE"
  else
    rm -rf "$THREAT_INTEL_STATE"
  fi
  if [ "$ENABLE_CLICKHOUSE" -eq 1 ]; then
    restore_clickhouse_install
    rm -rf "$CLICKHOUSE_BACKUP"
  fi
  if [ "$SERVER_UNIT_EXISTED" -eq 1 ]; then
    cp -a "$INSTALL_BACKUP/honeynet-server.service" /etc/systemd/system/honeynet-server.service
  else
    rm -f /etc/systemd/system/honeynet-server.service
  fi
  if [ "$BACKUP_TIMER_INSTALLED" -eq 1 ] && [ "$BACKUP_TIMER_WAS_ACTIVE" -eq 0 ]; then
    systemctl stop honeynet-backup.timer >/dev/null 2>&1 || true
  fi
  if [ "$VERIFY_BACKUP_TIMER_INSTALLED" -eq 1 ] && [ "$VERIFY_BACKUP_TIMER_WAS_ACTIVE" -eq 0 ]; then
    systemctl stop honeynet-verify-backup.timer >/dev/null 2>&1 || true
  fi
  if [ "$BACKUP_UNIT_EXISTED" -eq 1 ]; then
    cp -a "$INSTALL_BACKUP/honeynet-backup.service" /etc/systemd/system/honeynet-backup.service
  else
    rm -f /etc/systemd/system/honeynet-backup.service
  fi
  if [ "$BACKUP_TIMER_EXISTED" -eq 1 ]; then
    cp -a "$INSTALL_BACKUP/honeynet-backup.timer" /etc/systemd/system/honeynet-backup.timer
  else
    rm -f /etc/systemd/system/honeynet-backup.timer
  fi
  if [ "$VERIFY_BACKUP_UNIT_EXISTED" -eq 1 ]; then
    cp -a "$INSTALL_BACKUP/honeynet-verify-backup.service" /etc/systemd/system/honeynet-verify-backup.service
  else
    rm -f /etc/systemd/system/honeynet-verify-backup.service
  fi
  if [ "$VERIFY_BACKUP_TIMER_EXISTED" -eq 1 ]; then
    cp -a "$INSTALL_BACKUP/honeynet-verify-backup.timer" /etc/systemd/system/honeynet-verify-backup.timer
  else
    rm -f /etc/systemd/system/honeynet-verify-backup.timer
  fi
  if [ "$AGENT_UNIT_EXISTED" -eq 1 ]; then
    cp -a "$INSTALL_BACKUP/honeynet-agent.service" "$AGENT_UNIT"
  elif [ "$ENABLE_BUILTIN" -eq 1 ]; then
    rm -f "$AGENT_UNIT"
  fi
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [ "$SERVER_WAS_ENABLED" -eq 1 ]; then
    systemctl enable honeynet-server.service >/dev/null 2>&1 || true
  else
    systemctl disable honeynet-server.service >/dev/null 2>&1 || true
  fi
  if [ "$AGENT_WAS_ENABLED" -eq 1 ]; then
    systemctl enable honeynet-agent.service >/dev/null 2>&1 || true
  elif [ "$ENABLE_BUILTIN" -eq 1 ]; then
    systemctl disable honeynet-agent.service >/dev/null 2>&1 || true
  fi
  if [ "$BACKUP_TIMER_EXISTED" -eq 1 ] || [ "$BACKUP_TIMER_INSTALLED" -eq 1 ]; then
    if [ "$BACKUP_TIMER_WAS_ENABLED" -eq 1 ]; then
      systemctl enable honeynet-backup.timer >/dev/null 2>&1 || true
    else
      systemctl disable honeynet-backup.timer >/dev/null 2>&1 || true
    fi
    if [ "$BACKUP_TIMER_WAS_ACTIVE" -eq 1 ]; then
      systemctl start honeynet-backup.timer >/dev/null 2>&1 || true
    fi
  fi
  if [ "$VERIFY_BACKUP_TIMER_EXISTED" -eq 1 ] || [ "$VERIFY_BACKUP_TIMER_INSTALLED" -eq 1 ]; then
    if [ "$VERIFY_BACKUP_TIMER_WAS_ENABLED" -eq 1 ]; then
      systemctl enable honeynet-verify-backup.timer >/dev/null 2>&1 || true
    else
      systemctl disable honeynet-verify-backup.timer >/dev/null 2>&1 || true
    fi
    if [ "$VERIFY_BACKUP_TIMER_WAS_ACTIVE" -eq 1 ]; then
      systemctl start honeynet-verify-backup.timer >/dev/null 2>&1 || true
    fi
  fi
  if [ "$SERVER_WAS_RUNNING" -eq 1 ]; then
    if ! systemctl start honeynet-server.service >/dev/null 2>&1 || ! systemctl is-active --quiet honeynet-server.service 2>/dev/null; then
      echo "Rollback warning: failed to confirm honeynet-server.service is active." >&2
    fi
  fi
  if [ "$AGENT_WAS_RUNNING" -eq 1 ]; then
    if ! systemctl start honeynet-agent.service >/dev/null 2>&1 || ! systemctl is-active --quiet honeynet-agent.service 2>/dev/null; then
      echo "Rollback warning: failed to confirm honeynet-agent.service is active." >&2
    fi
  fi
  if [ "$BOOTSTRAP_SAVED" -eq 1 ]; then echo "First-start credentials retained for retry at $BOOTSTRAP." >&2; fi
  rm -rf "$INSTALL_BACKUP"
  exit "$status"
}
trap rollback_server_install EXIT
trap 'exit 1' INT TERM HUP

if [ "$ENABLE_BUILTIN" -eq 1 ]; then
  systemctl stop honeynet-agent.service >/dev/null 2>&1 || true
fi
systemctl stop honeynet-server.service >/dev/null 2>&1 || true

install -d -m 0755 "$PREFIX/bin" "$PREFIX/web" "$PREFIX/downloads" "$PREFIX/rules" "$PREFIX/scripts"
mv -f "$PREPARED/honeynet-server" "$PREFIX/bin/honeynet-server"
if [ -d "$PREFIX/web/dist" ]; then
  mv "$PREFIX/web/dist" "$PREPARED/old-web-dist"
fi
mv "$PREPARED/web-dist" "$PREFIX/web/dist"
if [ -d "$PREFIX/rules/builtin" ]; then
  mv "$PREFIX/rules/builtin" "$PREPARED/old-rules-builtin"
fi
mv "$PREPARED/rules-builtin" "$PREFIX/rules/builtin"
if [ "$ENABLE_BUILTIN" -eq 1 ]; then
  install -d -m 0755 "$PREFIX/templates/web"
  install -d -m 0755 "$PREFIX/agent/bin" "$PREFIX/agent/libexec"
  install -m 0755 "$PACKAGE_ROOT/bin/honeynet-agent" "$BUILTIN_AGENT_BIN"
  install -m 0755 "$PACKAGE_ROOT/bin/honeynet-agent-guard" "$BUILTIN_AGENT_GUARD"
  if [ -d "$PREFIX/templates/web/services" ]; then
    mv "$PREFIX/templates/web/services" "$PREPARED/old-services"
  fi
  mv "$PREPARED/services" "$PREFIX/templates/web/"
fi
if [ -d "$PREPARED/downloads" ]; then
  for file in "$PREPARED/downloads"/* "$PREPARED/downloads"/.[!.]* "$PREPARED/downloads"/..?*; do
    [ ! -f "$file" ] || mv "$file" "$PREFIX/downloads/"
  done
fi
chown -R root:root "$PREFIX/bin" "$PREFIX/web" "$PREFIX/rules"

# Install/refresh operational backup and migration scripts while preserving
# operator-installed offsite credentials (age binary, recipient.txt).
libexec_script_found=0
for libexec_script in backup-honeynet.sh verify-backup.sh export-backup.sh check-migration.sh; do
  if [ -f "$PACKAGE_ROOT/scripts/$libexec_script" ]; then
    libexec_script_found=1
    break
  fi
done
if [ "$libexec_script_found" -eq 1 ]; then
  install -d -m 0700 -o root -g root "$LIBEXEC_DIR"
  for libexec_script in backup-honeynet.sh verify-backup.sh export-backup.sh check-migration.sh; do
    if [ -f "$PACKAGE_ROOT/scripts/$libexec_script" ]; then
      libexec_tmp=$LIBEXEC_DIR/.${libexec_script}.tmp.$$
      install -m 0700 -o root -g root "$PACKAGE_ROOT/scripts/$libexec_script" "$libexec_tmp"
      mv -f "$libexec_tmp" "$LIBEXEC_DIR/$libexec_script"
    fi
  done
fi

install -d -m 0750 -o root -g honeynet "$CONFIG_DIR"
if [ "$ENABLE_BUILTIN" -eq 1 ]; then
  install -d -m 0700 -o root -g root "$AGENT_STATE"
fi
install -d -m 0700 -o honeynet -g honeynet "$PKI_DIR"
install -d -m 0700 -o honeynet -g honeynet "$VAULT_DIR" "$INGEST_WAL_DIR" "$WEB_BUNDLES_DIR"
# Keep the downloadable intelligence database in a dedicated writable state
# directory. /var/lib/honeynet itself remains root-owned so the Server cannot
# replace PKI or unrelated state even though systemd permits writes below it.
install -d -m 0750 -o honeynet -g honeynet "$THREAT_INTEL_STATE"
if [ -n "$IPIP_DB" ]; then
  if [ "$IPIP_DB" != "$INSTALLED_IPIP_DB" ]; then
    install -m 0640 -o root -g honeynet "$IPIP_DB" "$INSTALLED_IPIP_DB"
  fi
fi
if [ "$NEW_CONFIG" -eq 1 ]; then
  {
    echo "server:"
    printf '  addr: %s\n' "$(yaml_quote "$LISTEN")"
    printf '  public_url: %s\n' "$(yaml_quote "$PUBLIC_URL")"
    if [ "$CONSOLE_TLS_ENABLED" -eq 1 ]; then
      echo "  tls_enabled: true"
    else
      echo "  tls_enabled: false"
    fi
    printf '  web_dist: %s\n' "$(yaml_quote "$PREFIX/web/dist")"
    printf '  downloads_dir: %s\n' "$(yaml_quote "$PREFIX/downloads")"
    echo "agent:"
    printf '  addr: %s\n' "$(yaml_quote "$AGENT_LISTEN")"
    printf '  public_url: %s\n' "$(yaml_quote "$AGENT_PUBLIC_URL")"
    printf '  pki_dir: %s\n' "$(yaml_quote "$PKI_DIR")"
    echo "  tls_names:"
    printf '    - %s\n' "$(yaml_quote "${AGENT_HOST:-${HOST_IP:-127.0.0.1}}")"
	printf '    - %s\n' "$(yaml_quote "$AGENT_PROBE_HOST")"
	printf '    - %s\n' "$(yaml_quote "$CONSOLE_PROBE_HOST")"
    echo "    - 'localhost'"
    echo "    - '127.0.0.1'"
	echo "    - '::1'"
    echo "  certificate_validity: '9600h'"
    echo "  renew_before: '720h'"
    echo "geoip:"
    if [ -f "$INSTALLED_IPIP_DB" ]; then
      printf '  ipip_db_path: %s\n' "$(yaml_quote "$INSTALLED_IPIP_DB")"
    else
      echo "  ipip_db_path: ''"
    fi
    printf '  language: %s\n' "$(yaml_quote "$IPIP_LANGUAGE")"
    echo "threat_intelligence:"
    printf '  enabled: %s\n' "$THREAT_INTEL_ENABLED"
    printf '  database_path: %s\n' "$(yaml_quote "$THREAT_INTEL_DB")"
    printf '  download_url: %s\n' "$(yaml_quote "$THREAT_INTEL_URL")"
    printf '  update_interval: %s\n' "$(yaml_quote "$THREAT_INTEL_INTERVAL")"
    echo "detection:"
    printf '  rules_dir: %s\n' "$(yaml_quote "$PREFIX/rules/builtin")"
    echo "vault:"
    printf '  dir: %s\n' "$(yaml_quote "$VAULT_DIR")"
    echo "  quota_bytes: 10737418240"
    echo "ingest:"
    printf '  wal_dir: %s\n' "$(yaml_quote "$INGEST_WAL_DIR")"
    echo "  wal_max_bytes: 536870912"
    echo "web_bundles:"
    printf '  dir: %s\n' "$(yaml_quote "$WEB_BUNDLES_DIR")"
    echo "ai:"
    echo "  enabled: false"
    echo "  provider: 'openai-compatible'"
    echo "  base_url: ''"
    echo "  api_key: ''"
    echo "  model: ''"
    echo "  timeout: '45s'"
    echo "  send_raw_packet: false"
    echo "  mcp_enabled: false"
    echo "database:"
    printf '  dsn: %s\n' "$(yaml_quote "$MYSQL_DSN")"
    echo "auth:"
    printf '  jwt_secret: %s\n' "$(yaml_quote "$JWT_SECRET")"
    echo "  jwt_expires: '8h'"
    printf '  admin_username: %s\n' "$(yaml_quote "$ADMIN_USER")"
    printf '  admin_password: %s\n' "$(yaml_quote "$ADMIN_PASSWORD")"
    echo "builtin_agent:"
    printf '  seed_local_only: %s\n' "$SEED_LOCAL_ONLY"
    if [ "$ENABLE_BUILTIN" -eq 1 ]; then
      printf '  token: %s\n' "$(yaml_quote "$BUILTIN_TOKEN")"
    else
      echo "  token: ''"
    fi
    echo "cors:"
    echo "  origins:"
    printf '    - %s\n' "$(yaml_quote "$PUBLIC_URL")"
  } > "$CONFIG_PATH"
  chown root:honeynet "$CONFIG_PATH"
  chmod 0640 "$CONFIG_PATH"

  if [ "$ENABLE_BUILTIN" -eq 1 ]; then
    "$BUILTIN_AGENT_BIN" \
      --config "$AGENT_CONFIG" \
      --server "$CONSOLE_PROBE_URL" \
      --agent-url "$AGENT_PROBE_URL" \
      --node-id 00000000-0000-4000-8000-000000000001 \
      --registration-token "$BUILTIN_TOKEN" \
      --ca-cert "$PKI_DIR/ca.crt" \
      --state-dir "$AGENT_STATE" \
	  --template-root "$PREFIX/templates/web/services" \
      --init-only
  fi
else
  echo "Preserving existing configuration: $CONFIG_PATH"
fi

# The archive password is intentionally separate from server.yaml so backups,
# screenshots and configuration APIs cannot expose it. Existing secret files
# are preserved on upgrades unless the operator explicitly provides a value.
if [ -n "$THREAT_INTEL_PASSWORD" ]; then
  umask 077
  printf 'HONEYPOT_THREAT_INTEL_ARCHIVE_PASSWORD=%s\n' "$THREAT_INTEL_PASSWORD" > "$THREAT_INTEL_ENV"
  chown root:honeynet "$THREAT_INTEL_ENV"
  chmod 0640 "$THREAT_INTEL_ENV"
elif [ ! -e "$THREAT_INTEL_ENV" ]; then
  install -m 0640 -o root -g honeynet /dev/null "$THREAT_INTEL_ENV"
fi

install -m 0644 "$PACKAGE_ROOT/deploy/systemd/honeynet-server.service" /etc/systemd/system/honeynet-server.service
for backup_unit in honeynet-backup.service honeynet-backup.timer honeynet-verify-backup.service honeynet-verify-backup.timer; do
  if [ -f "$PACKAGE_ROOT/deploy/systemd/$backup_unit" ]; then
    install -m 0644 "$PACKAGE_ROOT/deploy/systemd/$backup_unit" "/etc/systemd/system/$backup_unit"
    case "$backup_unit" in
      honeynet-backup.timer) BACKUP_TIMER_INSTALLED=1 ;;
      honeynet-verify-backup.timer) VERIFY_BACKUP_TIMER_INSTALLED=1 ;;
    esac
  fi
done
if [ "$ENABLE_BUILTIN" -eq 1 ]; then
  install -m 0644 "$PACKAGE_ROOT/deploy/systemd/honeynet-agent.service" "$AGENT_UNIT"
fi
systemctl enable --no-reload honeynet-server.service >/dev/null
if [ "$ENABLE_BUILTIN" -eq 1 ] && [ -f "$AGENT_CONFIG" ]; then
  systemctl enable --no-reload honeynet-agent.service >/dev/null
fi
if [ -f /etc/systemd/system/honeynet-backup.timer ]; then
  systemctl enable --no-reload honeynet-backup.timer >/dev/null 2>&1 || true
fi
if [ -f /etc/systemd/system/honeynet-verify-backup.timer ]; then
  systemctl enable --no-reload honeynet-verify-backup.timer >/dev/null 2>&1 || true
fi
systemctl daemon-reload
verify_stage_files() {
  [ -f "$PREFIX/bin/honeynet-server" ] && [ -f "$CONFIG_PATH" ]
}
verify_stage_files || { echo "Install phase verification failed: stage-files" >&2; exit 1; }
mark_phase stage-files completed

# Phase 7: converge-services
if [ "$START_SERVICES" -eq 1 ]; then
  if [ "$NEW_CONFIG" -eq 1 ] && [ "$BOOTSTRAP_SAVED" -eq 0 ]; then save_bootstrap; fi
  systemctl start honeynet-server.service
  console_healthcheck() {
    if [ "$CONSOLE_TLS_ENABLED" -eq 1 ]; then
      curl --fail --silent --show-error --globoff --noproxy '*' --max-time 2 --cacert "$PKI_DIR/ca.crt" "$CONSOLE_PROBE_URL/healthz" >/dev/null 2>&1
    else
      curl --fail --silent --show-error --globoff --noproxy '*' --max-time 2 "$CONSOLE_PROBE_URL/healthz" >/dev/null 2>&1
    fi
  }
  console_readycheck() {
    if [ "$CONSOLE_TLS_ENABLED" -eq 1 ]; then
      curl --fail --silent --show-error --globoff --noproxy '*' --max-time 2 --cacert "$PKI_DIR/ca.crt" "$CONSOLE_PROBE_URL/readyz" >/dev/null 2>&1
    else
      curl --fail --silent --show-error --globoff --noproxy '*' --max-time 2 "$CONSOLE_PROBE_URL/readyz" >/dev/null 2>&1
    fi
  }
  ready_deadline=$(( $(date +%s) + 120 + READY_STABLE_SECONDS ))
  stable_since=
  poll_interval=2
  if [ "$READY_STABLE_SECONDS" -gt 0 ] && [ "$READY_STABLE_SECONDS" -lt 4 ]; then
    poll_interval=1
  fi
  while :; do
    if ! systemctl is-active --quiet honeynet-server.service; then
      echo "Honeynet Server stopped before passing its health check." >&2
      exit 1
    fi
    now_epoch=$(date +%s)
    if console_healthcheck && \
       curl --fail --silent --show-error --globoff --noproxy '*' --max-time 2 --cacert "$PKI_DIR/ca.crt" "$AGENT_PROBE_URL/healthz" >/dev/null 2>&1; then
      if [ -z "$stable_since" ]; then
        stable_since=$now_epoch
      fi
      if [ $((now_epoch - stable_since)) -ge "$READY_STABLE_SECONDS" ]; then
        break
      fi
    else
      stable_since=
    fi
    if [ "$now_epoch" -ge "$ready_deadline" ]; then
      echo "Honeynet console and Agent gateway did not maintain continuous /healthz readiness for ${READY_STABLE_SECONDS}s within deadline." >&2
      exit 1
    fi
    sleep "$poll_interval"
  done
  if [ "$ENABLE_BUILTIN" -eq 1 ] && [ -f "$AGENT_CONFIG" ]; then
    systemctl start honeynet-agent.service
  elif [ "$COLOCATED_BUILTIN_AGENT" -eq 1 ] && [ "$AGENT_WAS_RUNNING" -eq 1 ]; then
    if ! systemctl is-active --quiet honeynet-agent.service 2>/dev/null; then
      systemctl start honeynet-agent.service
    fi
  fi
  if [ -f /etc/systemd/system/honeynet-backup.timer ]; then
    systemctl start honeynet-backup.timer >/dev/null 2>&1 || echo "Warning: failed to start honeynet-backup.timer" >&2
  fi
  if [ -f /etc/systemd/system/honeynet-verify-backup.timer ]; then
    systemctl start honeynet-verify-backup.timer >/dev/null 2>&1 || echo "Warning: failed to start honeynet-verify-backup.timer" >&2
  fi
  mark_phase converge-services completed
elif [ "$RESOLVED_CLICKHOUSE_MODE" = docker ] && [ "$CLICKHOUSE_PREVIOUSLY_RUNNING" -eq 0 ]; then
  # --no-start prepares and validates the schema, then restores the original
  # stopped state instead of leaving a newly-created analytics container up.
  COMPOSE_PROJECT_NAME=honeynet-analytics docker compose --env-file /etc/honeynet/clickhouse.env -f "$PREFIX/deploy/clickhouse/compose.yaml" stop clickhouse >/dev/null
  mark_phase converge-services skipped
else
  mark_phase converge-services skipped
fi

# Phase 8: post-boot-verify
verify_admin_login() {
  login_user=${1:-admin}
  login_pass=${2:-}
  [ -n "$login_pass" ] || return 1
  payload=$(printf '{"username":"%s","password":"%s"}' "$(json_escape "$login_user")" "$(json_escape "$login_pass")")
  if [ "$CONSOLE_TLS_ENABLED" -eq 1 ]; then
    printf '%s' "$payload" | curl --fail --silent --globoff --noproxy '*' --max-time 5 \
      --cacert "$PKI_DIR/ca.crt" -H 'Content-Type: application/json' --data-binary @- \
      "$CONSOLE_PROBE_URL/api/v1/auth/login" -o /dev/null 2>/dev/null
  else
    printf '%s' "$payload" | curl --fail --silent --globoff --noproxy '*' --max-time 5 \
      -H 'Content-Type: application/json' --data-binary @- \
      "$CONSOLE_PROBE_URL/api/v1/auth/login" -o /dev/null 2>/dev/null
  fi
}

verify_admin_exists_in_db() {
  command -v mysql >/dev/null 2>&1 || return 1
  check_dsn=$MYSQL_DSN
  [ -n "$check_dsn" ] || check_dsn=$(yaml_scalar_from_config database dsn "$CONFIG_PATH")
  [ -n "$check_dsn" ] || return 1
  parse_mysql_dsn "$check_dsn" || return 1
  case "$DB_NAME" in
    ''|*[!A-Za-z0-9_\$-]*) return 1 ;;
  esac
  if [ "$DB_PROTO" = tcp ]; then
    if [ -n "$DB_PASS" ]; then
      admin_cnt=$(MYSQL_PWD="$DB_PASS" mysql --no-defaults --batch --skip-column-names \
        --protocol=TCP -h "$DB_HOST" ${DB_PORT:+-P "$DB_PORT"} -u "$DB_USER" "$DB_NAME" \
        --execute="SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1" 2>/dev/null) || return 1
    else
      admin_cnt=$(mysql --no-defaults --batch --skip-column-names \
        --protocol=TCP -h "$DB_HOST" ${DB_PORT:+-P "$DB_PORT"} -u "$DB_USER" "$DB_NAME" \
        --execute="SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1" 2>/dev/null) || return 1
    fi
  else
    if [ -n "$DB_PASS" ]; then
      admin_cnt=$(MYSQL_PWD="$DB_PASS" mysql --no-defaults --batch --skip-column-names \
        --protocol=SOCKET --socket="${DB_SOCKET:-/run/mysqld/mysqld.sock}" -u "$DB_USER" "$DB_NAME" \
        --execute="SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1" 2>/dev/null) || return 1
    else
      admin_cnt=$(mysql --no-defaults --batch --skip-column-names \
        --protocol=SOCKET --socket="${DB_SOCKET:-/run/mysqld/mysqld.sock}" -u "$DB_USER" "$DB_NAME" \
        --execute="SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1" 2>/dev/null) || return 1
    fi
  fi
  case "$admin_cnt" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$admin_cnt" -ge 1 ]
}

save_initial_credentials_once() {
  creds_user=${1:-admin}
  creds_pass=${2:-}
  [ -n "$creds_pass" ] || return 1
  old_umask=$(umask)
  umask 077
  creds_tmp=$(mktemp "$CONFIG_DIR/.initial-admin-credentials.XXXXXX") || { umask "$old_umask"; return 1; }
  if ! chmod 0600 "$creds_tmp" || \
     ! chown root:root "$creds_tmp" || \
     ! printf 'username=%s\npassword=%s\n' "$creds_user" "$creds_pass" > "$creds_tmp" || \
     ! mv -f "$creds_tmp" "$INITIAL_CREDS_FILE"; then
    rm -f "$creds_tmp"
    umask "$old_umask"
    return 1
  fi
  umask "$old_umask"
  INITIAL_CREDS_SAVED=1
}

scrub_admin_password_in_config() {
  [ -f "$CONFIG_PATH" ] && [ ! -L "$CONFIG_PATH" ] || return 1
  cfg_tmp=$(mktemp "$CONFIG_DIR/.server.yaml.tmp.XXXXXX") || return 1
  if ! awk '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { print; next }
    /^[^[:space:]][^:]*:[[:space:]]*($|#)/ {
      current = $0
      sub(/:.*/, "", current)
      print
      next
    }
    current == "auth" && $0 ~ /^[[:space:]]+admin_password[[:space:]]*:/ {
      match($0, /^[[:space:]]+/)
      print substr($0, RSTART, RLENGTH) "admin_password: \047\047"
      next
    }
    { print }
  ' "$CONFIG_PATH" > "$cfg_tmp" || [ ! -s "$cfg_tmp" ]; then
    rm -f "$cfg_tmp"
    return 1
  fi
  if [ -n "$(yaml_scalar_from_config auth admin_password "$cfg_tmp")" ] || \
     ! chown root:honeynet "$cfg_tmp" || \
     ! chmod 0640 "$cfg_tmp" || \
     ! mv -f "$cfg_tmp" "$CONFIG_PATH"; then
    rm -f "$cfg_tmp"
    return 1
  fi
}

verify_post_boot() {
  if [ "$START_SERVICES" -eq 1 ]; then
    console_healthcheck || return 1
    console_readycheck || {
      echo "Honeynet console /readyz check failed (database readiness)." >&2
      return 1
    }
    curl --fail --silent --show-error --globoff --noproxy '*' --max-time 2 --cacert "$PKI_DIR/ca.crt" "$AGENT_PROBE_URL/healthz" >/dev/null 2>&1 || return 1
    systemctl is-active --quiet honeynet-server.service || return 1
    if [ "$COLOCATED_BUILTIN_AGENT" -eq 1 ] && [ "$AGENT_WAS_RUNNING" -eq 1 ]; then
      systemctl is-active --quiet honeynet-agent.service || return 1
    fi
    # Run scripts/check-first-boot.py when present and host matches its contract
    # (TLS console + built-in agent + compatibility mode + fresh local-builtin or
    # explicit HONEYNET_FIRST_BOOT_BASELINE). Set HONEYNET_SKIP_FIRST_BOOT_CHECK=1 to skip.
    fb_user=$ADMIN_USER
    fb_pass=$ADMIN_PASSWORD
    [ -n "$fb_user" ] || fb_user=$(yaml_scalar_from_config auth admin_username "$CONFIG_PATH")
    [ -n "$fb_pass" ] || fb_pass=$(yaml_scalar_from_config auth admin_password "$CONFIG_PATH")
    ran_first_boot=0
    if [ "${HONEYNET_SKIP_FIRST_BOOT_CHECK:-0}" != 1 ] && \
       [ -f "$SCRIPT_DIR/check-first-boot.py" ] && \
       command -v python3 >/dev/null 2>&1 && \
       [ "$ENABLE_BUILTIN" -eq 1 ] && \
       [ "$CONSOLE_TLS_ENABLED" -eq 1 ] && \
       [ "$RESOLVED_CLICKHOUSE_MODE" = skip ] && \
       [ "$INSTALLED_VERSION" != unknown ]; then
      if [ -n "$fb_pass" ]; then
        if [ -n "${HONEYNET_FIRST_BOOT_BASELINE:-}" ]; then
          printf '%s\n' "$fb_pass" | python3 "$SCRIPT_DIR/check-first-boot.py" \
            --version "$INSTALLED_VERSION" --user "${fb_user:-admin}" \
            --console-port "$LISTEN_PORT" --agent-port "$AGENT_PORT" \
            --ca "$PKI_DIR/ca.crt" --baseline "$HONEYNET_FIRST_BOOT_BASELINE" || return 1
          ran_first_boot=1
          ADMIN_LOGIN_VERIFIED=1
        elif [ "$NEW_CONFIG" -eq 1 ] && [ "$SEED_LOCAL_ONLY" = true ]; then
          printf '%s\n' "$fb_pass" | python3 "$SCRIPT_DIR/check-first-boot.py" \
            --version "$INSTALLED_VERSION" --user "${fb_user:-admin}" \
            --console-port "$LISTEN_PORT" --agent-port "$AGENT_PORT" \
            --ca "$PKI_DIR/ca.crt" || return 1
          ran_first_boot=1
          ADMIN_LOGIN_VERIFIED=1
        fi
      fi
    fi
    if [ "$NEW_CONFIG" -eq 1 ] && [ "$ran_first_boot" -eq 0 ] && [ -n "$fb_pass" ]; then
      verify_admin_login "${fb_user:-admin}" "$fb_pass" || return 1
      ADMIN_LOGIN_VERIFIED=1
    fi
  else
    [ -f "$PREFIX/bin/honeynet-server" ] && [ -f "$CONFIG_PATH" ] && [ -f /etc/systemd/system/honeynet-server.service ] || return 1
  fi
}
if ! verify_post_boot; then
  echo "Install phase verification failed: post-boot-verify" >&2
  exit 1
fi
mark_phase post-boot-verify completed

if [ "$START_SERVICES" -eq 1 ] && [ -f "$CONFIG_PATH" ] && [ ! -L "$CONFIG_PATH" ]; then
  remaining_admin_pass=$(yaml_scalar_from_config auth admin_password "$CONFIG_PATH")
  if [ -n "$remaining_admin_pass" ]; then
    cfg_admin_user=$(yaml_scalar_from_config auth admin_username "$CONFIG_PATH")
    [ -n "$cfg_admin_user" ] || cfg_admin_user=${ADMIN_USER:-admin}
    if [ "$NEW_CONFIG" -eq 1 ] && [ "$ADMIN_LOGIN_VERIFIED" -eq 1 ]; then
      if { [ "$GENERATED_PASSWORD" -eq 1 ] || [ "$PASSWORD_FROM_BOOTSTRAP" -eq 1 ]; } && [ ! -t 1 ]; then
        save_initial_credentials_once "$cfg_admin_user" "$remaining_admin_pass" || {
          echo "Failed to preserve generated initial administrator credentials before scrubbing $CONFIG_PATH." >&2
          exit 1
        }
      fi
      scrub_admin_password_in_config || {
        echo "Failed to scrub bootstrap auth.admin_password from $CONFIG_PATH." >&2
        exit 1
      }
      ADMIN_PASSWORD_SCRUBBED=1
    elif [ "$NEW_CONFIG" -eq 0 ]; then
      if verify_admin_exists_in_db || verify_admin_login "$cfg_admin_user" "$remaining_admin_pass"; then
        if scrub_admin_password_in_config; then
          ADMIN_PASSWORD_SCRUBBED=1
        else
          echo "Warning: failed to scrub auth.admin_password from $CONFIG_PATH." >&2
        fi
      else
        echo "Warning: could not verify existing administrator account; leaving auth.admin_password unchanged in $CONFIG_PATH." >&2
      fi
    fi
  fi
fi

trap - EXIT INT TERM HUP
if [ "$BOOTSTRAP_SAVED" -eq 1 ]; then rm -f "$BOOTSTRAP"; fi
rm -rf "$PREPARED"
rm -rf "$INSTALL_BACKUP"
[ ! -n "$CLICKHOUSE_BACKUP" ] || rm -rf "$CLICKHOUSE_BACKUP"

unit_state_label() {
  unit_name=$1
  if [ ! -f "/etc/systemd/system/$unit_name" ]; then
    printf 'not installed'
    return 0
  fi
  if systemctl is-active --quiet "$unit_name" 2>/dev/null; then
    active_lbl=active
  else
    active_lbl=inactive
  fi
  if systemctl is-enabled --quiet "$unit_name" 2>/dev/null; then
    enabled_lbl=enabled
  else
    enabled_lbl=disabled
  fi
  printf '%s (%s)' "$active_lbl" "$enabled_lbl"
}

ca_sha256_fingerprint() {
  [ -f "$PKI_DIR/ca.crt" ] || return 0
  if command -v openssl >/dev/null 2>&1; then
    openssl x509 -noout -fingerprint -sha256 -in "$PKI_DIR/ca.crt" 2>/dev/null | sed 's/^.*=//'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$PKI_DIR/ca.crt" | awk '{print $1}'
  fi
}

CA_FINGERPRINT=$(ca_sha256_fingerprint || true)
BACKUP_TIMER_STATE=$(unit_state_label honeynet-backup.timer)
VERIFY_TIMER_STATE=$(unit_state_label honeynet-verify-backup.timer)
if [ "$ENABLE_BUILTIN" -eq 1 ] || [ "$COLOCATED_BUILTIN_AGENT" -eq 1 ]; then
  if [ "$SEED_LOCAL_ONLY" = true ]; then
    BUILTIN_AGENT_LABEL="enabled (--local-builtin: 127.0.0.1:18080/18022/18023/21306/24379)"
  else
    BUILTIN_AGENT_LABEL="enabled (direct ports: 80/22/23/3306/6379)"
  fi
  STATUS_CMD="systemctl status honeynet-server honeynet-agent"
else
  BUILTIN_AGENT_LABEL="server-only (no local built-in agent)"
  STATUS_CMD="systemctl status honeynet-server"
fi

echo "Honeynet Server installed at $PREFIX"
echo "========================================================================"
echo "  Honeynet Deployment Summary ($INSTALLED_VERSION)"
echo "========================================================================"
echo "Console: $PUBLIC_URL"
echo "Agent Gateway: $AGENT_PUBLIC_URL"
if [ "$CONSOLE_TLS_ENABLED" -eq 1 ]; then
  echo "Console TLS uses the Honeynet CA at $PKI_DIR/ca.crt; import that CA into administrator browsers before opening the console."
fi
if [ -n "$CA_FINGERPRINT" ]; then
  echo "CA SHA-256 Fingerprint: $CA_FINGERPRINT"
fi
echo "Administrator: $ADMIN_USER"
if [ "$GENERATED_PASSWORD" -eq 1 ] && [ -t 1 ]; then
  echo "Generated administrator password: $ADMIN_PASSWORD"
  echo "Save this password now; it will not be displayed again."
elif [ "$ADMIN_PASSWORD_SCRUBBED" -eq 1 ] && [ "$INITIAL_CREDS_SAVED" -eq 1 ]; then
  echo "Bootstrap auth.admin_password was scrubbed from $CONFIG_PATH and saved once (mode 0600, root:root) at $INITIAL_CREDS_FILE; record it and remove that file."
elif [ "$ADMIN_PASSWORD_SCRUBBED" -eq 1 ]; then
  echo "Bootstrap auth.admin_password has been scrubbed from $CONFIG_PATH."
elif [ "$GENERATED_PASSWORD" -eq 1 ] || [ "$BOOTSTRAP_SAVED" -eq 1 ]; then
  echo "Initial administrator credentials are in the protected configuration at $CONFIG_PATH."
fi
echo "Built-in Agent: $BUILTIN_AGENT_LABEL"
echo "ClickHouse Mode: ${RESOLVED_CLICKHOUSE_MODE:-skip}${CLICKHOUSE_FALLBACK_NOTE}"
echo "Backup Timer: $BACKUP_TIMER_STATE"
echo "Verify-Backup Timer: $VERIFY_TIMER_STATE"
echo "Metrics Endpoint: $CONSOLE_PROBE_URL/metrics (direct loopback only unless observability.metrics_token is configured)"
echo "Firewall Ports: TCP ${LISTEN_PORT} (console), TCP ${AGENT_PORT} (agent mTLS); keep ClickHouse 8123/9000 loopback-only"
echo "Status: $STATUS_CMD"
echo "Timers: systemctl list-timers 'honeynet-*'"
echo "Logs:   journalctl -u honeynet-server -f"
echo "========================================================================"
