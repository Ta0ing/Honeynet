#!/bin/bash -p
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
source "$(dirname -- "${BASH_SOURCE[0]}")/backup-honeynet.sh"

# This function runs only in a disposable service. No client or server gets
# near a MySQL path before all three private mounts have been verified.
isolated_restore() {
  set -euo pipefail
  umask 077
  export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
  local work=$1 archive=$2 binding target content ready=0 before after
  for binding in data:/var/lib/mysql run:/run/mysqld log:/var/log/mysql; do
    target=${binding#*:}
    [[ -d $target && $target -ef "$work/${binding%:*}" ]] || fail "missing isolated mount: $target"
    content=$(find "$target" -mindepth 1 -print -quit)
    [[ -z $content ]] || fail "expected empty isolated mount: $target"
  done
  local server=(mysqld --no-defaults --user=mysql --datadir=/var/lib/mysql
    --pid-file=/run/mysqld/mysqld.pid --socket=/run/mysqld/mysqld.sock --log-error=/var/log/mysql/error.log
    --skip-networking --mysqlx=OFF --skip-log-bin --event-scheduler=DISABLED --local-infile=OFF
    --secure-file-priv=NULL --performance-schema=OFF --innodb-buffer-pool-size=64M
    --innodb-redo-log-capacity=32M --max-allowed-packet=128M --max-connections=8 --table-open-cache=128)
  "${server[@]}" --initialize-insecure </dev/null >/dev/null 2>&1 || fail "isolated initialization failed"
  "${server[@]}" </dev/null >/dev/null 2>&1 &
  child=$!
  trap 'kill -TERM "$child" 2>/dev/null || true; wait "$child" || true' EXIT
  trap 'exit 1' HUP INT TERM
  for attempt in {1..90}; do
    kill -0 "$child" 2>/dev/null || fail "isolated MySQL stopped"
    if [[ -s /run/mysqld/mysqld.pid && $(</run/mysqld/mysqld.pid) == "$child" ]] &&
       [[ $(mysql_local mysql -NBe "SELECT @@skip_networking AND NOT @@log_bin AND
            @@event_scheduler='DISABLED' AND @@datadir='/var/lib/mysql/' AND
            @@socket='/run/mysqld/mysqld.sock'" 2>/dev/null) == 1 ]]; then
      ready=1
      break
    fi
    sleep 1
  done
  (( ready )) || fail "isolated MySQL did not become ready"

  # Disable client commands (including reconnect and shell escapes) on input.
  gzip -dc "$archive" | mysql_local mysql --batch --binary-mode --skip-reconnect --local-infile=0 \
    --max-allowed-packet=128M >/dev/null 2>&1 || fail "isolated import failed"
  before=$(gzip -dc "$archive" | sha256sum)
  after=$(dump_honeynet 2>/dev/null | sha256sum)
  [[ $before == "$after" ]] || fail "restored schema or data differs from the snapshot"
}

check_only=0
if [[ ${1:-} == --check-only ]]; then check_only=1; shift; fi
(( $# <= 1 )) || fail "usage: verify-backup.sh [--check-only] [snapshot-name]"
lock_store
name=${1:-}
if [[ $# == 0 ]]; then
  for path in "$store"/honeynet-*; do
    if [[ ${path##*/} =~ $name_pattern ]]; then name=${path##*/}; fi
  done
fi
[[ $name =~ $name_pattern ]] || fail "no matching snapshot"
snapshot=$store/$name
valid_snapshot "$snapshot" "$name" && check_archives "$snapshot" || fail "snapshot integrity check failed"
echo "PASS integrity $name"
(( check_only == 0 )) || exit 0

archive=$snapshot/mysql.sql.gz
bytes=$(gzip -dc "$archive" | wc -c)
budget=$(free_kib)
(( budget > bytes/1024*4 + 1048576 )) || fail "insufficient space for isolated restore"
work=$(mktemp -d "$store/.restore.XXXXXXXXXX")
trap 'rm -r --one-file-system -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
install -d -o mysql -g mysql -m 0700 "$work"/{data,run,log}
{
  declare -f fail mysql_local dump_honeynet isolated_restore
  echo 'isolated_restore "$@"'
} | systemd-run --quiet --wait --pipe --collect \
  --property=PrivateNetwork=yes --property=RestrictAddressFamilies=AF_UNIX \
  --property=PrivateTmp=yes --property=ProtectHome=yes --property=ProtectSystem=strict \
  --property=NoNewPrivileges=yes --property=UMask=0077 --property=RuntimeMaxSec=1h \
  --property=MemoryMax=768M --property=CPUQuota=80% --property=Nice=10 \
  --property="BindPaths=$work/data:/var/lib/mysql $work/run:/run/mysqld $work/log:/var/log/mysql" \
  /bin/bash -p -s -- "$work" "$archive"
echo "PASS isolated restore and re-export $name"
