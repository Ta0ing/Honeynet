#!/bin/sh
set -eu

CONFIG_DIR=/etc/honeynet
ENV_FILE=$CONFIG_DIR/clickhouse.env
ANALYTICS_CONFIG=$CONFIG_DIR/analytics.yaml
SKIP_SMOKE=0
CLICKHOUSE_MODE=auto
PROJECT_NAME=honeynet-analytics

usage() {
  echo "Usage: $0 [--clickhouse-mode auto|native|docker|skip] [--skip-clickhouse] [--env-file FILE] [--analytics-config FILE] [--skip-smoke]"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --clickhouse-mode) CLICKHOUSE_MODE=$2; shift 2 ;;
    --skip-clickhouse) CLICKHOUSE_MODE=skip; shift ;;
    --env-file) ENV_FILE=$2; shift 2 ;;
    --analytics-config) ANALYTICS_CONFIG=$2; shift 2 ;;
    --skip-smoke) SKIP_SMOKE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$CLICKHOUSE_MODE" in
  auto|native|docker|skip) ;;
  *) echo "Invalid --clickhouse-mode: $CLICKHOUSE_MODE (expected auto, native, docker, or skip)" >&2; exit 2 ;;
esac

if [ "$CLICKHOUSE_MODE" = skip ]; then
  echo "Skipping ClickHouse installation (--clickhouse-mode skip)."
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "This installer must run as root." >&2
  exit 1
fi

native_clickhouse_available() {
  command -v clickhouse-server >/dev/null 2>&1 ||
    (command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files clickhouse-server.service 2>/dev/null | grep -q '^clickhouse-server\.service')
}

docker_compose_available() {
  command -v docker >/dev/null 2>&1 &&
    docker compose version >/dev/null 2>&1 &&
    docker info >/dev/null 2>&1
}

RESOLVED_MODE=$CLICKHOUSE_MODE
if [ "$RESOLVED_MODE" = auto ]; then
  if native_clickhouse_available; then
    RESOLVED_MODE=native
  elif docker_compose_available; then
    RESOLVED_MODE=docker
  else
    echo "No ClickHouse runtime detected. Install native clickhouse-server + clickhouse-client (recommended without Docker), install and start Docker Engine with Compose v2, or rerun with --clickhouse-mode skip (--skip-clickhouse)." >&2
    exit 1
  fi
fi

if [ "$RESOLVED_MODE" = native ]; then
  if ! native_clickhouse_available; then
    echo "Native ClickHouse mode requested, but clickhouse-server (or clickhouse-server.service) was not found. Install clickhouse-server and clickhouse-client, or use --clickhouse-mode docker|skip." >&2
    exit 1
  fi
  command -v clickhouse-client >/dev/null 2>&1 || {
    echo "Native ClickHouse mode requires clickhouse-client. Install clickhouse-client, or use --clickhouse-mode docker|skip." >&2
    exit 1
  }
else
  command -v docker >/dev/null 2>&1 || {
    echo "Docker is required for --clickhouse-mode docker. Install Docker Engine with the Compose plugin, install native clickhouse-server, or rerun with --clickhouse-mode skip (--skip-clickhouse)." >&2
    exit 1
  }
  docker compose version >/dev/null 2>&1 || {
    echo "Docker Compose v2 is required. Install the docker-compose-plugin package, install native clickhouse-server, or rerun with --clickhouse-mode skip (--skip-clickhouse)." >&2
    exit 1
  }
  docker info >/dev/null 2>&1 || {
    echo "Docker daemon is unavailable. Start Docker and retry, install native clickhouse-server, or rerun with --clickhouse-mode skip (--skip-clickhouse)." >&2
    exit 1
  }
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PACKAGE_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
COMPOSE_FILE=$PACKAGE_ROOT/deploy/clickhouse/compose.yaml
BOOTSTRAP_SCRIPT=$PACKAGE_ROOT/deploy/clickhouse/init/bootstrap.sh
MIGRATIONS_DIR=$PACKAGE_ROOT/migrations/clickhouse
for required in \
  "$BOOTSTRAP_SCRIPT" \
  "$MIGRATIONS_DIR/001_security_events.sql" \
  "$MIGRATIONS_DIR/002_event_rollups.sql" \
  "$MIGRATIONS_DIR/003_correlation_columns.sql"; do
  if [ ! -f "$required" ]; then
    echo "Incomplete ClickHouse deployment assets: missing $required" >&2
    exit 1
  fi
done
if [ "$RESOLVED_MODE" = docker ] && [ ! -f "$COMPOSE_FILE" ]; then
  echo "Incomplete ClickHouse deployment assets: missing $COMPOSE_FILE" >&2
  exit 1
fi

random_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

sha256_text() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | awk '{print $1}'
  else
    printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
  fi
}

ENV_DIR=$(dirname "$ENV_FILE")
ANALYTICS_DIR=$(dirname "$ANALYTICS_CONFIG")
if ! getent group honeynet >/dev/null 2>&1; then
  groupadd --system honeynet
fi
if [ ! -d "$CONFIG_DIR" ]; then
  install -d -m 0750 -o root -g honeynet "$CONFIG_DIR"
fi
if [ "$ENV_DIR" != "$CONFIG_DIR" ] && [ "$ENV_DIR" != "$ANALYTICS_DIR" ] && [ ! -d "$ENV_DIR" ]; then
  install -d -m 0700 -o root -g root "$ENV_DIR"
fi
if [ "$ANALYTICS_DIR" != "$CONFIG_DIR" ] && [ ! -d "$ANALYTICS_DIR" ]; then
  install -d -m 0750 -o root -g honeynet "$ANALYTICS_DIR"
fi

if [ ! -f "$ENV_FILE" ]; then
  migrate_password=$(random_hex)
  app_password=$(random_hex)
  ingest_password=$(random_hex)
  query_password=$(random_hex)
  umask 077
  {
    echo "HONEYPOT_CLICKHOUSE_DATABASE=honeynet_analytics"
    echo "HONEYPOT_CLICKHOUSE_HTTP_PORT=8123"
    echo "HONEYPOT_CLICKHOUSE_NATIVE_PORT=9000"
    printf 'HONEYPOT_CLICKHOUSE_MIGRATE_PASSWORD=%s\n' "$migrate_password"
    printf 'HONEYPOT_CLICKHOUSE_APP_PASSWORD=%s\n' "$app_password"
    printf 'HONEYPOT_CLICKHOUSE_APP_PASSWORD_SHA256=%s\n' "$(sha256_text "$app_password")"
    printf 'HONEYPOT_CLICKHOUSE_INGEST_PASSWORD=%s\n' "$ingest_password"
    printf 'HONEYPOT_CLICKHOUSE_INGEST_PASSWORD_SHA256=%s\n' "$(sha256_text "$ingest_password")"
    printf 'HONEYPOT_CLICKHOUSE_QUERY_PASSWORD=%s\n' "$query_password"
    printf 'HONEYPOT_CLICKHOUSE_QUERY_PASSWORD_SHA256=%s\n' "$(sha256_text "$query_password")"
  } > "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
  echo "Generated protected ClickHouse credentials: $ENV_FILE"
else
  chown root:root "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
  echo "Preserving existing ClickHouse credentials: $ENV_FILE"
fi

# shellcheck disable=SC1090
set -a
. "$ENV_FILE"
set +a
: "${HONEYPOT_CLICKHOUSE_DATABASE:?missing HONEYPOT_CLICKHOUSE_DATABASE in $ENV_FILE}"
: "${HONEYPOT_CLICKHOUSE_MIGRATE_PASSWORD:?missing HONEYPOT_CLICKHOUSE_MIGRATE_PASSWORD in $ENV_FILE}"
: "${HONEYPOT_CLICKHOUSE_APP_PASSWORD:?missing HONEYPOT_CLICKHOUSE_APP_PASSWORD in $ENV_FILE}"
: "${HONEYPOT_CLICKHOUSE_APP_PASSWORD_SHA256:?missing HONEYPOT_CLICKHOUSE_APP_PASSWORD_SHA256 in $ENV_FILE}"
: "${HONEYPOT_CLICKHOUSE_INGEST_PASSWORD:?missing HONEYPOT_CLICKHOUSE_INGEST_PASSWORD in $ENV_FILE}"
: "${HONEYPOT_CLICKHOUSE_INGEST_PASSWORD_SHA256:?missing HONEYPOT_CLICKHOUSE_INGEST_PASSWORD_SHA256 in $ENV_FILE}"
: "${HONEYPOT_CLICKHOUSE_QUERY_PASSWORD:?missing HONEYPOT_CLICKHOUSE_QUERY_PASSWORD in $ENV_FILE}"
: "${HONEYPOT_CLICKHOUSE_QUERY_PASSWORD_SHA256:?missing HONEYPOT_CLICKHOUSE_QUERY_PASSWORD_SHA256 in $ENV_FILE}"
for digest in \
  "$HONEYPOT_CLICKHOUSE_APP_PASSWORD_SHA256" \
  "$HONEYPOT_CLICKHOUSE_INGEST_PASSWORD_SHA256" \
  "$HONEYPOT_CLICKHOUSE_QUERY_PASSWORD_SHA256"; do
  case "$digest" in
    *[!0-9a-f]*|'') echo "ClickHouse password hashes must be lowercase SHA-256 digests." >&2; exit 2 ;;
  esac
  [ "${#digest}" -eq 64 ] || { echo "ClickHouse password hashes must contain exactly 64 hexadecimal characters." >&2; exit 2; }
done

case "$HONEYPOT_CLICKHOUSE_DATABASE" in
  ''|*[!A-Za-z0-9_]*) echo "Invalid ClickHouse database identifier: $HONEYPOT_CLICKHOUSE_DATABASE" >&2; exit 2 ;;
esac
CH_NATIVE_PORT=${HONEYPOT_CLICKHOUSE_NATIVE_PORT:-9000}

if [ "$RESOLVED_MODE" = native ]; then
  ch_admin_user=${HONEYPOT_CLICKHOUSE_ADMIN_USER:-${CLICKHOUSE_USER:-default}}
  ch_admin_pass=${HONEYPOT_CLICKHOUSE_ADMIN_PASSWORD:-${CLICKHOUSE_PASSWORD:-}}
  access_dropin_created=0
  if [ "$ch_admin_user" = default ] && [ -d /etc/clickhouse-server/users.d ] && [ ! -f /etc/clickhouse-server/users.d/90-honeynet-access.xml ]; then
    umask 027
    cat > /etc/clickhouse-server/users.d/90-honeynet-access.xml <<'XML'
<clickhouse>
  <users>
    <default>
      <access_management>1</access_management>
    </default>
  </users>
</clickhouse>
XML
    if getent group clickhouse >/dev/null 2>&1; then
      chown root:clickhouse /etc/clickhouse-server/users.d/90-honeynet-access.xml
      chmod 0640 /etc/clickhouse-server/users.d/90-honeynet-access.xml
    else
      chmod 0644 /etc/clickhouse-server/users.d/90-honeynet-access.xml
    fi
    access_dropin_created=1
    echo "Enabled access_management for default ClickHouse user via /etc/clickhouse-server/users.d/90-honeynet-access.xml"
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files clickhouse-server.service 2>/dev/null | grep -q '^clickhouse-server\.service'; then
    if [ "$access_dropin_created" -eq 1 ] && systemctl is-active --quiet clickhouse-server.service 2>/dev/null; then
      systemctl restart clickhouse-server.service >/dev/null
    else
      systemctl enable --now clickhouse-server.service >/dev/null
    fi
  fi
  attempt=0
  ready=0
  while [ "$attempt" -lt 60 ]; do
    if clickhouse-client --host 127.0.0.1 --port "$CH_NATIVE_PORT" --user "$ch_admin_user" --password "$ch_admin_pass" --query "SELECT 1" >/dev/null 2>&1; then
      ready=1
      break
    fi
    attempt=$((attempt + 1))
    sleep 2
  done
  if [ "$ready" -ne 1 ]; then
    echo "Timed out waiting for native ClickHouse at 127.0.0.1:$CH_NATIVE_PORT." >&2
    exit 1
  fi
  clickhouse-client --host 127.0.0.1 --port "$CH_NATIVE_PORT" --user "$ch_admin_user" --password "$ch_admin_pass" \
    --query "CREATE DATABASE IF NOT EXISTS ${HONEYPOT_CLICKHOUSE_DATABASE}"
  CLICKHOUSE_DB=$HONEYPOT_CLICKHOUSE_DATABASE \
  CLICKHOUSE_PORT=$CH_NATIVE_PORT \
  CLICKHOUSE_USER=$ch_admin_user \
  CLICKHOUSE_PASSWORD=$ch_admin_pass \
  HONEYPOT_CLICKHOUSE_MIGRATIONS_DIR=$MIGRATIONS_DIR \
  bash "$BOOTSTRAP_SCRIPT"
  if [ "$SKIP_SMOKE" -eq 0 ]; then
    smoke_id="smoke-$(date -u +%Y%m%dT%H%M%SZ)-$$"
    now=$(date -u "+%Y-%m-%d %H:%M:%S.000")
    printf '%s\n' "{\"event_id\":\"$smoke_id\",\"node_id\":\"smoke-node\",\"pot_id\":\"\",\"decoy_id\":\"\",\"service\":\"honeynet\",\"event_type\":\"system.smoke\",\"event_time\":\"$now\",\"ingested_at\":\"$now\",\"src_ip\":\"127.0.0.1\",\"src_port\":0,\"dst_ip\":\"127.0.0.1\",\"dst_port\":0,\"geo\":\"local\",\"asn\":\"\",\"raw_packet\":\"\",\"payload\":\"{}\",\"tags\":\"[\\\"system-smoke\\\"]\",\"detections\":\"[]\",\"agent_rule_revision\":0,\"server_rule_revision\":0,\"session_id\":\"\",\"has_credential\":0,\"credential_username\":\"\",\"credential_password\":\"\",\"credential_auth_response\":\"\",\"credential_mechanism\":\"\",\"record_version\":1}" | \
      clickhouse-client --host 127.0.0.1 --port "$CH_NATIVE_PORT" --user honeynet_app --password "$HONEYPOT_CLICKHOUSE_APP_PASSWORD" --database "$HONEYPOT_CLICKHOUSE_DATABASE" --query "INSERT INTO security_events FORMAT JSONEachRow"
    count=$(clickhouse-client --host 127.0.0.1 --port "$CH_NATIVE_PORT" --user honeynet_app --password "$HONEYPOT_CLICKHOUSE_APP_PASSWORD" --database "$HONEYPOT_CLICKHOUSE_DATABASE" --query "SELECT uniqExact(event_id) FROM security_events WHERE event_id = {event_id:String}" --param_event_id "$smoke_id")
    clickhouse-client --host 127.0.0.1 --port "$CH_NATIVE_PORT" --user "$ch_admin_user" --password "$ch_admin_pass" --database "$HONEYPOT_CLICKHOUSE_DATABASE" --query "ALTER TABLE security_events DELETE WHERE event_id = {event_id:String}" --param_event_id "$smoke_id" >/dev/null 2>&1 || true
    [ "$count" = 1 ] || { echo "Native ClickHouse smoke query expected one event, got $count" >&2; exit 1; }
    schema_version=$(clickhouse-client --host 127.0.0.1 --port "$CH_NATIVE_PORT" --user honeynet_app --password "$HONEYPOT_CLICKHOUSE_APP_PASSWORD" --database "$HONEYPOT_CLICKHOUSE_DATABASE" --query "SELECT toUInt32(ifNull(max(version), 0)) FROM schema_migrations FINAL")
    [ "$schema_version" -ge 3 ] || { echo "Native ClickHouse smoke expected schema version 3 or newer, got $schema_version" >&2; exit 1; }
    echo "Native ClickHouse write/query smoke passed: $smoke_id"
  fi
else
  COMPOSE_PROJECT_NAME=$PROJECT_NAME docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d

  container_id=$(COMPOSE_PROJECT_NAME=$PROJECT_NAME docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" ps -q clickhouse)
  if [ -z "$container_id" ]; then
    echo "ClickHouse container was not created." >&2
    exit 1
  fi

  attempt=0
  while [ "$attempt" -lt 60 ]; do
    health=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container_id" 2>/dev/null || true)
    case "$health" in
      healthy) break ;;
      unhealthy|exited|dead)
        COMPOSE_PROJECT_NAME=$PROJECT_NAME docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" logs --tail=80 clickhouse >&2 || true
        echo "ClickHouse failed its health check: $health" >&2
        exit 1
        ;;
    esac
    attempt=$((attempt + 1))
    sleep 2
  done
  if [ "$health" != "healthy" ]; then
    COMPOSE_PROJECT_NAME=$PROJECT_NAME docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" logs --tail=80 clickhouse >&2 || true
    echo "Timed out waiting for ClickHouse health." >&2
    exit 1
  fi

  "$SCRIPT_DIR/migrate-clickhouse.sh" --env-file "$ENV_FILE"
  if [ "$SKIP_SMOKE" -eq 0 ]; then
    "$SCRIPT_DIR/smoke-clickhouse.sh" --env-file "$ENV_FILE"
  fi
fi

# Enable a newly generated Server configuration only after the engine, schema,
# least-privilege application account, and write/read path have all succeeded.
# Existing settings are never rewritten during an install or upgrade.
if [ ! -f "$ANALYTICS_CONFIG" ]; then
  umask 027
  {
    echo "# Generated by install-clickhouse.sh. MySQL remains the business database."
    echo "analytics:"
    echo "  enabled: true"
    printf '  dsn: "clickhouse://honeynet_app:%s@127.0.0.1:%s/%s"\n' "$HONEYPOT_CLICKHOUSE_APP_PASSWORD" "${HONEYPOT_CLICKHOUSE_NATIVE_PORT:-9000}" "$HONEYPOT_CLICKHOUSE_DATABASE"
    printf '  database: "%s"\n' "$HONEYPOT_CLICKHOUSE_DATABASE"
    echo "  table: \"security_events\""
    echo "  max_open_conns: 10"
    echo "  max_idle_conns: 5"
    echo "  conn_max_lifetime: \"1h\""
    echo "  dial_timeout: \"5s\""
    echo "  read_timeout: \"30s\""
  } > "$ANALYTICS_CONFIG"
  chown root:honeynet "$ANALYTICS_CONFIG"
  chmod 0640 "$ANALYTICS_CONFIG"
  echo "Generated Server analytics configuration: $ANALYTICS_CONFIG"
else
  echo "Preserving existing analytics configuration: $ANALYTICS_CONFIG"
fi

echo "ClickHouse security analytics engine is ready (mode: $RESOLVED_MODE)."
echo "HTTP endpoint: 127.0.0.1:${HONEYPOT_CLICKHOUSE_HTTP_PORT:-8123}"
echo "Native endpoint: 127.0.0.1:$CH_NATIVE_PORT"
if [ "$RESOLVED_MODE" = docker ]; then
  echo "Data volume: ${HONEYPOT_CLICKHOUSE_VOLUME:-honeynet_analytics_clickhouse_data}"
fi
