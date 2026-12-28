#!/bin/bash -p
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
source "$(dirname -- "${BASH_SOURCE[0]}")/backup-honeynet.sh"

verify_status_file=${VERIFY_STATUS_FILE:-$store/verify-status.json}
verify_status_public_file=${VERIFY_STATUS_PUBLIC_FILE:-/var/lib/honeynet/verify-status.json}
verify_status_enabled=0
verify_status_written=0
verify_last_error=
verify_mode=full
work=

mirror_verify_status() {
  local payload=$1 pub_dir pub_tmp
  [[ -n ${verify_status_public_file:-} ]] || return 0
  pub_dir=${verify_status_public_file%/*}
  [[ -n $pub_dir && $verify_status_public_file == /* && -d $pub_dir && ! -L $pub_dir ]] || return 0
  [[ ! -L $verify_status_public_file ]] || return 0
  pub_tmp=$(mktemp "$pub_dir/.verify-status.XXXXXXXXXX" 2>/dev/null) || return 0
  if ! printf '%s' "$payload" >"$pub_tmp" 2>/dev/null; then
    rm -f -- "$pub_tmp" 2>/dev/null || true
    return 0
  fi
  if getent group honeynet >/dev/null 2>&1; then
    if chown root:honeynet "$pub_tmp" 2>/dev/null && chmod 0640 "$pub_tmp" 2>/dev/null && mv -fT -- "$pub_tmp" "$verify_status_public_file" 2>/dev/null; then
      return 0
    fi
  elif [[ -n ${VERIFY_STATUS_PUBLIC_FILE:-} ]]; then
    if chmod 0640 "$pub_tmp" 2>/dev/null && mv -fT -- "$pub_tmp" "$verify_status_public_file" 2>/dev/null; then
      return 0
    fi
  fi
  rm -f -- "$pub_tmp" 2>/dev/null || true
  return 0
}

write_verify_status() {
  local state=$1 detail=${2:-} mode=${3:-${verify_mode:-full}} now_epoch now_iso
  local last_success_epoch=0 last_success_at= last_snapshot=
  local last_failure_epoch=0 last_failure_at= err_msg= tmp= public_payload= status_dir=
  status_dir=${verify_status_file%/*}
  [[ -n $status_dir && -d $status_dir && ! -L $status_dir ]] || return 0
  [[ $mode == full || $mode == check-only ]] || mode=full
  now_epoch=$(date -u +%s)
  now_iso=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if [[ -f $verify_status_file && ! -L $verify_status_file ]]; then
    last_success_epoch=$(status_json_field last_success_epoch "$verify_status_file")
    last_success_at=$(status_json_field last_success_at "$verify_status_file")
    last_snapshot=$(status_json_field last_snapshot "$verify_status_file")
    last_failure_epoch=$(status_json_field last_failure_epoch "$verify_status_file")
    last_failure_at=$(status_json_field last_failure_at "$verify_status_file")
  fi
  [[ $last_success_epoch =~ ^[0-9]+$ ]] || last_success_epoch=0
  [[ $last_failure_epoch =~ ^[0-9]+$ ]] || last_failure_epoch=0
  [[ $last_success_at =~ ^[0-9T:Z-]*$ ]] || last_success_at=
  [[ $last_failure_at =~ ^[0-9T:Z-]*$ ]] || last_failure_at=
  [[ -z $last_snapshot || $last_snapshot =~ $name_pattern ]] || last_snapshot=
  if [[ $state == ok ]]; then
    if [[ $mode == full ]]; then
      last_success_epoch=$now_epoch
      last_success_at=$now_iso
    fi
    if [[ $detail =~ $name_pattern ]]; then last_snapshot=$detail; fi
    err_msg=
  else
    last_failure_epoch=$now_epoch
    last_failure_at=$now_iso
    err_msg=$(sanitize_text "$detail")
    err_msg=${err_msg:0:160}
    err_msg=$(json_escape_str "$err_msg")
  fi
  tmp=$(mktemp "$status_dir/.verify-status.XXXXXXXXXX") || return 0
  if ! chmod 0600 "$tmp" || \
     ! printf '{"status":"%s","mode":"%s","last_attempt_epoch":%s,"last_attempt_at":"%s","last_success_epoch":%s,"last_success_at":"%s","last_failure_epoch":%s,"last_failure_at":"%s","last_snapshot":"%s","error":"%s"}\n' \
       "$state" "$mode" "$now_epoch" "$now_iso" "$last_success_epoch" "$last_success_at" \
       "$last_failure_epoch" "$last_failure_at" "$last_snapshot" "$err_msg" >"$tmp" || \
     ! mv -fT -- "$tmp" "$verify_status_file"; then
    rm -f -- "$tmp"
    return 0
  fi
  public_payload=$(printf '{"status":"%s","mode":"%s","last_attempt_epoch":%s,"last_attempt_at":"%s","last_success_epoch":%s,"last_success_at":"%s","last_failure_epoch":%s,"last_failure_at":"%s","last_snapshot":"%s","error":""}\n' \
    "$state" "$mode" "$now_epoch" "$now_iso" "$last_success_epoch" "$last_success_at" \
    "$last_failure_epoch" "$last_failure_at" "$last_snapshot")
  mirror_verify_status "$public_payload" || true
}

verify_exit_handler() {
  local rc=$?
  if [[ -n ${work:-} && -d $work ]]; then rm -r --one-file-system -- "$work" || true; fi
  if (( rc != 0 && ${verify_status_enabled:-0} == 1 && ${verify_status_written:-0} == 0 )); then
    verify_status_written=1
    write_verify_status failed "${verify_last_error:-verify exited with status $rc}" "$verify_mode" || true
  fi
}

fail() {
  verify_last_error="$*"
  if (( ${verify_status_enabled:-0} == 1 && ${verify_status_written:-0} == 0 )); then
    verify_status_written=1
    write_verify_status failed "$verify_last_error" "$verify_mode" || true
  fi
  echo "Honeynet backup: $*" >&2
  exit 1
}

# This function runs only in a disposable service. No client or server gets
# near a MySQL path before all three private mounts have been verified.
isolated_restore() {
  set -euo pipefail
  umask 077
  export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
  local work=$1 archive=$2 db_name=${3:-honeynet} binding target content ready=0 before after err_file
  local db_use_root_socket=1 db_pass=
  [[ $db_name =~ ^[A-Za-z0-9_$-]+$ ]] || fail "invalid database name in snapshot"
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
  err_file=$(mktemp)
  if ! gzip -dc "$archive" | mysql_local mysql --batch --binary-mode --skip-reconnect --local-infile=0 \
    --max-allowed-packet=128M >/dev/null 2>"$err_file"; then
    emit_sanitized_stderr "$err_file" "mysql restore stderr"
    rm -f -- "$err_file"
    fail "isolated import failed"
  fi
  rm -f -- "$err_file"
  before=$(gzip -dc "$archive" | sha256sum)
  err_file=$(mktemp)
  if ! after=$(dump_honeynet 2>"$err_file" | sha256sum); then
    emit_sanitized_stderr "$err_file" "mysqldump re-export stderr"
    rm -f -- "$err_file"
    fail "isolated re-export failed"
  fi
  rm -f -- "$err_file"
  [[ $before == "$after" ]] || fail "restored schema or data differs from the snapshot"
}

verify_main() {
  check_only=0
  if [[ ${1:-} == --check-only ]]; then check_only=1; shift; fi
  if (( check_only == 1 )); then verify_mode=check-only; else verify_mode=full; fi
  (( $# <= 1 )) || fail "usage: verify-backup.sh [--check-only] [snapshot-name]"
  lock_store
  verify_status_enabled=1
  verify_status_written=0
  verify_last_error=
  work=
  trap verify_exit_handler EXIT
  trap 'exit 1' HUP INT TERM
  prune_stale_dirs '.restore.*'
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
  if (( check_only != 0 )); then
    verify_status_written=1
    write_verify_status ok "$name" check-only || true
    exit 0
  fi

  archive=$snapshot/mysql.sql.gz
  snapshot_db=$(gzip -dc "$archive" | awk '
    /^USE `[A-Za-z0-9_$-]+`;$/ {
      s = $0; sub(/^USE `/, "", s); sub(/`;$/, "", s); print s; exit
    }
    /^CREATE DATABASE .* `[A-Za-z0-9_$-]+`/ {
      match($0, /`[A-Za-z0-9_$-]+`/)
      print substr($0, RSTART + 1, RLENGTH - 2); exit
    }
  ' || true)
  [[ -n $snapshot_db ]] || snapshot_db=honeynet
  [[ $snapshot_db =~ ^[A-Za-z0-9_$-]+$ ]] || fail "invalid database name in snapshot"
  bytes=$(gzip -dc "$archive" | wc -c)
  budget=$(free_kib)
  (( budget > bytes/1024*4 + 1048576 )) || fail "insufficient space for isolated restore"
  id -u mysql >/dev/null 2>&1 || fail "required system user 'mysql' not found"
  id -g mysql >/dev/null 2>&1 || fail "required system group 'mysql' not found"
  command -v mysqld >/dev/null 2>&1 || fail "required binary 'mysqld' not found in PATH"
  command -v systemd-run >/dev/null 2>&1 || fail "required binary 'systemd-run' not found in PATH"
  work=$(mktemp -d "$store/.restore.XXXXXXXXXX")
  install -d -o mysql -g mysql -m 0700 "$work"/{data,run,log}
  {
    declare -f fail emit_sanitized_stderr mysql_local dump_honeynet isolated_restore
    echo 'isolated_restore "$@"'
  } | systemd-run --quiet --wait --pipe --collect \
    --property=PrivateNetwork=yes --property=RestrictAddressFamilies=AF_UNIX \
    --property=PrivateTmp=yes --property=ProtectHome=yes --property=ProtectSystem=strict \
    --property=NoNewPrivileges=yes --property=UMask=0077 --property=RuntimeMaxSec=1h \
    --property=MemoryMax=768M --property=CPUQuota=80% --property=Nice=10 \
    --property="BindPaths=$work/data:/var/lib/mysql $work/run:/run/mysqld $work/log:/var/log/mysql" \
    /bin/bash -p -s -- "$work" "$archive" "$snapshot_db"
  verify_status_written=1
  write_verify_status ok "$name" full || true
  echo "PASS isolated restore and re-export $name"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then verify_main "$@"; fi
