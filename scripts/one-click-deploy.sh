#!/bin/sh
# One-click native Linux bootstrapper for Honeynet Server (+ optional built-in Agent).
# Preflights the host, optionally installs/provisions a local MySQL/MariaDB database
# with a CSPRNG password (never echoed), chooses conflict-free ports, enables TLS
# and --local-builtin by default, and delegates installation to install-server.sh.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INSTALL_SCRIPT=$SCRIPT_DIR/install-server.sh
NETWORK_LIB=$SCRIPT_DIR/lib/network.sh
CONFIG_PATH=/etc/honeynet/server.yaml

[ -r "$NETWORK_LIB" ] || { echo "Incomplete package: missing $NETWORK_LIB" >&2; exit 1; }
. "$NETWORK_LIB"

DRY_RUN=0
AUTO_YES=0
INSTALL_DB=0
MYSQL_DSN=${HONEYPOT_DATABASE_DSN:-}
DB_NAME=honeynet
DB_USER=honeynet
CONSOLE_TLS=1
LISTEN=
PUBLIC_URL=${HONEYPOT_PUBLIC_URL:-}
AGENT_LISTEN=
AGENT_PUBLIC_URL=${HONEYPOT_AGENT_PUBLIC_URL:-}
CLICKHOUSE_MODE=optional
SERVER_ONLY=0
LOCAL_BUILTIN=1
IPIP_DB=${HONEYPOT_IPIP_DB_PATH:-}
NO_START=0
DB_PROVISIONED=0
DB_PROVISION_MODE=

usage() {
  cat <<'EOF'
Usage: one-click-deploy.sh [OPTIONS]

Native Linux one-click bootstrapper for Honeynet Server.
Runs preflight checks, auto-provisions a local MySQL/MariaDB database when
--mysql-dsn is omitted, enables Console TLS, selects free ports (443/8443),
uses --local-builtin to avoid colliding with :22/:80/:3306, and sets
--clickhouse-mode optional so deployments succeed with or without ClickHouse.

Options:
  --dry-run                    Print planned actions without making changes
  -y, --yes                    Non-interactive confirmation
  --install-db                 Install MySQL/MariaDB via apt-get/dnf if missing
  --mysql-dsn DSN              Use an existing MySQL 8/MariaDB Go DSN (prefer HONEYPOT_DATABASE_DSN env)
  --db-name NAME               Local DB name to provision (default: honeynet)
  --db-user USER               Local DB user to provision (default: honeynet)
  --listen HOST:PORT           Override console listen address (default: auto 443 -> 8443 -> 8080)
  --public-url URL             Override console public URL
  --agent-listen HOST:PORT     Override Agent mTLS gateway listen address (default: auto 8443 -> 8444)
  --agent-public-url URL       Override Agent mTLS gateway public URL
  --console-tls                Enable native Console TLS (default)
  --no-console-tls             Disable native Console TLS (HTTP behind reverse proxy)
  --clickhouse-mode MODE       auto|native|docker|optional|skip (default: optional)
  --server-only                Install Server only without local built-in Agent
  --public-pots                Do not pass --local-builtin (bind default ports 80/22/23/3306/6379)
  --ipip-db FILE               Optional authorized IPIP.net .ipdb file
  --no-start                   Stage files and units without starting services
  -h, --help                   Show this help and exit
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    -y|--yes) AUTO_YES=1; shift ;;
    --install-db) INSTALL_DB=1; shift ;;
    --mysql-dsn) MYSQL_DSN=$2; shift 2 ;;
    --db-name) DB_NAME=$2; shift 2 ;;
    --db-user) DB_USER=$2; shift 2 ;;
    --listen) LISTEN=$2; shift 2 ;;
    --public-url) PUBLIC_URL=$2; shift 2 ;;
    --agent-listen) AGENT_LISTEN=$2; shift 2 ;;
    --agent-public-url) AGENT_PUBLIC_URL=$2; shift 2 ;;
    --console-tls) CONSOLE_TLS=1; shift ;;
    --no-console-tls) CONSOLE_TLS=0; shift ;;
    --clickhouse-mode) CLICKHOUSE_MODE=$2; shift 2 ;;
    --server-only) SERVER_ONLY=1; shift ;;
    --public-pots) LOCAL_BUILTIN=0; shift ;;
    --ipip-db) IPIP_DB=$2; shift 2 ;;
    --no-start) NO_START=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$CLICKHOUSE_MODE" in
  auto|native|docker|optional|skip) ;;
  *) echo "Invalid --clickhouse-mode: $CLICKHOUSE_MODE (expected auto, native, docker, optional, or skip)" >&2; exit 2 ;;
esac

case "$DB_NAME" in
  ''|*[!A-Za-z0-9_]*) echo "Invalid --db-name: only letters, digits, and underscore are allowed." >&2; exit 2 ;;
esac
case "$DB_USER" in
  ''|*[!A-Za-z0-9_]*) echo "Invalid --db-user: only letters, digits, and underscore are allowed." >&2; exit 2 ;;
esac

[ -x "$INSTALL_SCRIPT" ] || { echo "Incomplete package: missing executable $INSTALL_SCRIPT" >&2; exit 1; }

random_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    od -An -N24 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

port_in_use() {
  check_port=$1
  if command -v ss >/dev/null 2>&1; then
    ss -H -ltn 2>/dev/null | awk -v p="$check_port" '
      {
        addr = $4
        n = split(addr, parts, ":")
        if (parts[n] == p) { found = 1; exit }
      }
      END { exit !found }
    '
    return $?
  fi
  if command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | awk -v p="$check_port" '
      $1 ~ /^tcp/ {
        addr = $4
        n = split(addr, parts, ":")
        if (parts[n] == p) { found = 1; exit }
      }
      END { exit !found }
    '
    return $?
  fi
  return 1
}

pick_free_port() {
  exclude_port=$1
  shift
  for candidate in "$@"; do
    [ "$candidate" != "$exclude_port" ] || continue
    if ! port_in_use "$candidate"; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  printf '%s\n' "$1"
}

detect_arch() {
  raw_arch=$(uname -m 2>/dev/null || echo unknown)
  case "$raw_arch" in
    x86_64|amd64) printf 'amd64\n' ;;
    aarch64|arm64) printf 'arm64\n' ;;
    *) printf '%s\n' "$raw_arch" ;;
  esac
}

detect_pkg_mgr() {
  if command -v apt-get >/dev/null 2>&1; then
    printf 'apt\n'
  elif command -v dnf >/dev/null 2>&1; then
    printf 'dnf\n'
  elif command -v yum >/dev/null 2>&1; then
    printf 'yum\n'
  else
    printf 'none\n'
  fi
}

find_mysql_socket() {
  for cand in /run/mysqld/mysqld.sock /var/run/mysqld/mysqld.sock /var/lib/mysql/mysql.sock /tmp/mysql.sock; do
    if [ -S "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

mysql_service_name() {
  command -v systemctl >/dev/null 2>&1 || return 1
  for svc in mysql.service mariadb.service mysqld.service; do
    if systemctl list-unit-files "$svc" 2>/dev/null | grep -q "^${svc}"; then
      printf '%s\n' "$svc"
      return 0
    fi
  done
  return 1
}

run_root_mysql() {
  sock=$(find_mysql_socket || true)
  if [ -n "$sock" ]; then
    mysql --no-defaults --protocol=SOCKET --socket="$sock" -u root --batch "$@"
  else
    mysql --no-defaults -u root --batch "$@"
  fi
}

mysql_root_responsive() {
  printf 'SELECT 1;\n' | run_root_mysql --skip-column-names >/dev/null 2>&1
}

mysql_tcp_responsive() {
  user=$1
  pass=$2
  MYSQL_PWD="$pass" mysql --no-defaults --protocol=TCP -h 127.0.0.1 -P 3306 -u "$user" \
    --batch --skip-column-names --execute='SELECT 1' >/dev/null 2>&1
}

mysql_socket_responsive() {
  user=$1
  pass=$2
  sock=$3
  [ -n "$sock" ] && [ -S "$sock" ] || return 1
  MYSQL_PWD="$pass" mysql --no-defaults --protocol=SOCKET --socket="$sock" -u "$user" \
    --batch --skip-column-names --execute='SELECT 1' >/dev/null 2>&1
}

check_disk_space() {
  target_dir=$1
  [ -d "$target_dir" ] || target_dir=/
  avail_kib=$(df -Pk "$target_dir" 2>/dev/null | awk 'END { print $4 }')
  case "$avail_kib" in
    ''|*[!0-9]*) return 0 ;;
  esac
  # Require at least 2 GiB free (2097152 KiB) for binaries, templates, and backups.
  if [ "$avail_kib" -lt 2097152 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "WARN: low disk space under $target_dir (${avail_kib} KiB free; recommend >= 2097152 KiB)." >&2
    else
      echo "ERROR: insufficient disk space under $target_dir (${avail_kib} KiB free; require >= 2097152 KiB)." >&2
      exit 1
    fi
  fi
}

echo "========================================================================"
echo "  Honeynet One-Click Native Linux Deployment"
echo "========================================================================"

OS_NAME=$(uname -s 2>/dev/null || echo unknown)
ARCH=$(detect_arch)
PKG_MGR=$(detect_pkg_mgr)
EXISTING_INSTALL=0
[ -f "$CONFIG_PATH" ] && EXISTING_INSTALL=1

echo "Preflight: OS=$OS_NAME arch=$ARCH pkg_mgr=$PKG_MGR existing_config=$EXISTING_INSTALL"

if [ "$OS_NAME" != Linux ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "WARN: non-Linux host ($OS_NAME) detected; continuing because --dry-run is set." >&2
  else
    echo "ERROR: one-click-deploy.sh requires Linux with systemd (detected: $OS_NAME)." >&2
    exit 1
  fi
fi

if [ "$(id -u)" -ne 0 ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "WARN: not running as root; continuing because --dry-run is set." >&2
  else
    echo "ERROR: one-click-deploy.sh must run as root (try: sudo $0 ...)." >&2
    exit 1
  fi
fi

if ! command -v systemctl >/dev/null 2>&1; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "WARN: systemd (systemctl) not found; continuing because --dry-run is set." >&2
  else
    echo "ERROR: systemd (systemctl) is required for native Linux deployment." >&2
    exit 1
  fi
fi

check_disk_space /opt
check_disk_space /var

MISSING_TOOLS=
for tool in tar gzip curl openssl sha256sum awk sed df du; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    MISSING_TOOLS="$MISSING_TOOLS $tool"
  fi
done
if [ -n "$MISSING_TOOLS" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "WARN: missing prerequisite tools:$MISSING_TOOLS" >&2
  else
    echo "ERROR: missing required tools:$MISSING_TOOLS" >&2
    exit 1
  fi
fi

MISSING_DB_TOOLS=
for tool in mysql mysqldump; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    MISSING_DB_TOOLS="$MISSING_DB_TOOLS $tool"
  fi
done
DB_SVC=$(mysql_service_name || true)
DB_SOCK=$(find_mysql_socket || true)

if [ "$EXISTING_INSTALL" -eq 0 ] && [ -z "$MYSQL_DSN" ]; then
  if [ -n "$MISSING_DB_TOOLS" ] || { [ -z "$DB_SVC" ] && [ -z "$DB_SOCK" ]; }; then
    install_hint="Install MySQL 8 or MariaDB server+client, or pass --mysql-dsn."
    case "$PKG_MGR" in
      apt) install_hint="apt-get update && apt-get install -y mysql-server mysql-client (or mariadb-server mariadb-client)" ;;
      dnf) install_hint="dnf install -y mariadb-server mariadb" ;;
      yum) install_hint="yum install -y mariadb-server mariadb" ;;
    esac
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "PLAN: local MySQL/MariaDB not ready (missing tools:$MISSING_DB_TOOLS; service=${DB_SVC:-none}); would install or prompt: $install_hint"
    elif [ "$INSTALL_DB" -eq 1 ]; then
      echo "Installing local MySQL/MariaDB via $PKG_MGR..."
      case "$PKG_MGR" in
        apt)
          export DEBIAN_FRONTEND=noninteractive
          apt-get update -qq
          apt-get install -y mysql-server mysql-client || apt-get install -y mariadb-server mariadb-client
          ;;
        dnf)
          dnf install -y mariadb-server mariadb
          ;;
        yum)
          yum install -y mariadb-server mariadb
          ;;
        *)
          echo "ERROR: no supported package manager (apt/dnf/yum) found. $install_hint" >&2
          exit 1
          ;;
      esac
      DB_SVC=$(mysql_service_name || true)
    else
      echo "ERROR: local MySQL/MariaDB server+client not found (missing tools:$MISSING_DB_TOOLS; service=${DB_SVC:-none})." >&2
      echo "Rerun with --install-db to install automatically, run: $install_hint" >&2
      echo "Or pass an existing database via --mysql-dsn / HONEYPOT_DATABASE_DSN." >&2
      exit 1
    fi
  fi
fi

# Choose conflict-free ports for fresh installs when not explicitly set.
if [ -z "$LISTEN" ]; then
  if [ "$CONSOLE_TLS" -eq 1 ]; then
    CHOSEN_CONSOLE_PORT=$(pick_free_port "" 443 8443 8080 9443 18443)
  else
    CHOSEN_CONSOLE_PORT=$(pick_free_port "" 8080 8081 18080)
  fi
  LISTEN=":$CHOSEN_CONSOLE_PORT"
else
  CHOSEN_CONSOLE_PORT=$(honeynet_listen_port "$LISTEN") || {
    echo "ERROR: invalid --listen address: $LISTEN" >&2
    exit 2
  }
fi

if [ -z "$AGENT_LISTEN" ]; then
  CHOSEN_AGENT_PORT=$(pick_free_port "$CHOSEN_CONSOLE_PORT" 8443 8444 9444 18444)
  AGENT_LISTEN=":$CHOSEN_AGENT_PORT"
else
  CHOSEN_AGENT_PORT=$(honeynet_listen_port "$AGENT_LISTEN") || {
    echo "ERROR: invalid --agent-listen address: $AGENT_LISTEN" >&2
    exit 2
  }
fi

if [ "$CHOSEN_CONSOLE_PORT" = "$CHOSEN_AGENT_PORT" ]; then
  echo "ERROR: --listen ($LISTEN) and --agent-listen ($AGENT_LISTEN) cannot use the same port ($CHOSEN_CONSOLE_PORT)." >&2
  exit 2
fi

HOST_IP=$(honeynet_detect_host_ip)
HOST_URL=$(honeynet_format_url_host "${HOST_IP:-127.0.0.1}")
if [ -z "$PUBLIC_URL" ]; then
  SCHEME=http
  [ "$CONSOLE_TLS" -eq 1 ] && SCHEME=https
  case "$CHOSEN_CONSOLE_PORT" in
    80|443) PUBLIC_URL="$SCHEME://$HOST_URL" ;;
    *) PUBLIC_URL="$SCHEME://$HOST_URL:$CHOSEN_CONSOLE_PORT" ;;
  esac
fi
if [ -z "$AGENT_PUBLIC_URL" ]; then
  AGENT_HOST=$(honeynet_url_host "$PUBLIC_URL" 2>/dev/null || printf '%s' "${HOST_IP:-127.0.0.1}")
  AGENT_PUBLIC_URL="https://$(honeynet_format_url_host "$AGENT_HOST"):$CHOSEN_AGENT_PORT"
fi

echo "Planned configuration:"
echo "  Console listen   : $LISTEN ($PUBLIC_URL, TLS=$CONSOLE_TLS)"
echo "  Agent mTLS       : $AGENT_LISTEN ($AGENT_PUBLIC_URL)"
if [ "$SERVER_ONLY" -eq 1 ]; then
  echo "  Built-in Agent   : disabled (--server-only)"
elif [ "$LOCAL_BUILTIN" -eq 1 ]; then
  echo "  Built-in Agent   : enabled (--local-builtin, loopback 18080/18022/18023/21306/24379)"
else
  echo "  Built-in Agent   : enabled (default ports 80/22/23/3306/6379)"
fi
echo "  ClickHouse mode  : $CLICKHOUSE_MODE"
if [ "$EXISTING_INSTALL" -eq 1 ]; then
  echo "  Database         : existing installation detected ($CONFIG_PATH will be preserved)"
elif [ -n "$MYSQL_DSN" ]; then
  echo "  Database         : operator-supplied DSN (value redacted)"
else
  echo "  Database         : auto-provision local MySQL/MariaDB '$DB_NAME' (user '$DB_USER', CSPRNG password)"
fi
echo "  Start services   : $([ "$NO_START" -eq 1 ] && echo no || echo yes)"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "Dry-run complete. No packages installed, no database created, no files modified."
  exit 0
fi

if [ "$AUTO_YES" -eq 0 ]; then
  if [ ! -t 0 ]; then
    echo "ERROR: non-interactive stdin requires --yes (or use --dry-run to preview)." >&2
    exit 2
  fi
  printf "Proceed with Honeynet deployment? [Y/n] "
  read -r answer || answer=n
  case "$answer" in
    ''|y|Y|yes|YES) ;;
    *) echo "Aborted."; exit 0 ;;
  esac
fi

# Auto-provision local MySQL/MariaDB when DSN is omitted on a fresh install.
if [ "$EXISTING_INSTALL" -eq 0 ] && [ -z "$MYSQL_DSN" ]; then
  if [ -n "$DB_SVC" ] && ! systemctl is-active --quiet "$DB_SVC" 2>/dev/null; then
    echo "Starting $DB_SVC..."
    systemctl enable --now "$DB_SVC" >/dev/null
    # Wait briefly for authenticated root MySQL socket/TCP readiness.
    i=0
    while [ "$i" -lt 15 ]; do
      if mysql_root_responsive; then
        break
      fi
      i=$((i + 1))
      sleep 1
    done
  fi
  DB_PASS=$(random_secret)
  [ -n "$DB_PASS" ] || { echo "ERROR: failed to generate CSPRNG database password." >&2; exit 1; }
  DB_SOCK=$(find_mysql_socket || true)
  DB_COLLATE=utf8mb4_0900_ai_ci
  db_ver=$(printf 'SELECT VERSION();\n' | run_root_mysql --skip-column-names 2>/dev/null || true)
  case "$db_ver" in
    *MariaDB*|*mariadb*|5.*) DB_COLLATE=utf8mb4_unicode_ci ;;
  esac
  echo "Provisioning local database '$DB_NAME' and user '$DB_USER' (password never echoed)..."
  run_root_mysql >/dev/null <<SQL
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE ${DB_COLLATE};
CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'127.0.0.1';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
SQL
  if mysql_tcp_responsive "$DB_USER" "$DB_PASS"; then
    MYSQL_DSN="${DB_USER}:${DB_PASS}@tcp(127.0.0.1:3306)/${DB_NAME}?charset=utf8mb4&parseTime=true&loc=Local"
    DB_PROVISION_MODE="tcp(127.0.0.1:3306)"
  elif mysql_socket_responsive "$DB_USER" "$DB_PASS" "$DB_SOCK"; then
    MYSQL_DSN="${DB_USER}:${DB_PASS}@unix(${DB_SOCK})/${DB_NAME}?charset=utf8mb4&parseTime=true&loc=Local"
    DB_PROVISION_MODE="unix(${DB_SOCK})"
  else
    echo "ERROR: database provisioned, but authenticated MySQL check failed on both TCP 127.0.0.1:3306 and local Unix socket (${DB_SOCK:-none})." >&2
    exit 1
  fi
  unset DB_PASS
  DB_PROVISIONED=1
fi

set -- --listen "$LISTEN" --public-url "$PUBLIC_URL" \
       --agent-listen "$AGENT_LISTEN" --agent-public-url "$AGENT_PUBLIC_URL" \
       --clickhouse-mode "$CLICKHOUSE_MODE"
if [ "$CONSOLE_TLS" -eq 1 ]; then
  set -- "$@" --console-tls
else
  set -- "$@" --no-console-tls
fi
if [ "$SERVER_ONLY" -eq 1 ]; then
  set -- "$@" --server-only
elif [ "$LOCAL_BUILTIN" -eq 1 ]; then
  set -- "$@" --local-builtin
fi
if [ -n "$IPIP_DB" ]; then
  set -- "$@" --ipip-db "$IPIP_DB"
fi
if [ "$NO_START" -eq 1 ]; then
  set -- "$@" --no-start
fi

# Pass DSN solely via environment so credentials never appear in argv/ps output.
if [ -n "$MYSQL_DSN" ]; then
  export HONEYPOT_DATABASE_DSN="$MYSQL_DSN"
fi

"$INSTALL_SCRIPT" "$@"

if [ "$DB_PROVISIONED" -eq 1 ]; then
  echo "Local database '$DB_NAME' provisioned via $DB_PROVISION_MODE; credentials saved only in $CONFIG_PATH (mode 0640)."
fi
