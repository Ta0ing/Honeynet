#!/bin/bash -p
# Native Linux deployment, local MySQL via root's Unix socket only.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset TAR_OPTIONS GZIP
shopt -s nullglob dotglob

store=/var/backups/honeynet
name_pattern='^honeynet-[0-9]{8}T[0-9]{12}Z$'
keep=7
required=(
  etc/honeynet/{server.yaml,builtin-agent.json}
  var/lib/honeynet/pki/{ca.crt,ca.key,server.crt,server.key}
  var/lib/honeynet-agent/pki/{ca.crt,client.crt,client.key}
  etc/systemd/system/honeynet-{server,agent}.service
)

fail() { echo "Honeynet backup: $*" >&2; exit 1; }

lock_store() {
  (( EUID == 0 )) || fail "root required"
  [[ $(realpath -m "$store") == "$store" ]] || fail "unsafe backup path"
  if [[ ! -e $store ]]; then mkdir -m 0700 "$store"; fi
  [[ -d $store && $(stat -c %u:%g:%a "$store") == 0:0:700 ]] || fail "expected $store owned by root:root, mode 0700"
  exec 9<"$store"
  flock -n 9 || fail "another backup or verification is running"
}

free_kib() {
  # Keep at least 2 GiB free, even when space is tight before rotation.
  local free
  free=$(df -Pk "$store" | awk 'END { print $4 }') || return 1
  [[ $free =~ ^[0-9]+$ ]] && (( free > 2097152 )) || fail "insufficient free space"
  echo "$((free - 2097152))"
}

mysql_local() {
  local client=$1
  shift
  env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C "$client" --no-defaults \
    --protocol=SOCKET --socket=/run/mysqld/mysqld.sock --user=root "$@"
}

dump_honeynet() {
  mysql_local mysqldump --single-transaction --quick --skip-lock-tables --no-tablespaces \
    --routines --events --triggers --set-gtid-purged=OFF --hex-blob --default-character-set=utf8mb4 \
    --max-allowed-packet=128M --skip-column-statistics --skip-comments --order-by-primary --databases honeynet
}

# The manifest is data, never a source of filenames, commands or settings.
valid_snapshot() {
  local path=$1 name=$2 file hashes
  [[ -d $path && ! -L $path && $(stat -c %u:%g:%a "$path") == 0:0:700 ]] || return 1
  local members=("$path"/*)
  (( ${#members[@]} == 4 )) || return 1
  for file in "$path"/{SNAPSHOT,mysql.sql.gz,state.tar.gz,SHA256SUMS}; do
    [[ -f $file && ! -L $file && -s $file && $(stat -c %u:%g:%a:%h "$file") == 0:0:600:1 ]] || return 1
  done
  [[ $(<"$path/SNAPSHOT") == "honeynet-native-v1 $name" ]] || return 1
  hashes=$(cd "$path" && sha256sum SNAPSHOT mysql.sql.gz state.tar.gz) || return 1
  [[ $hashes == "$(<"$path/SHA256SUMS")" ]]
}

check_archives() {
  # Reading to EOF checks the gzip CRC as well as the dump's essential DDL and footer.
  gzip -dc "$1/mysql.sql.gz" | awk '
    /^CREATE TABLE `(users|nodes|pot_instances|events|alerts)` / { core[$3] = 1 }
    NF { last = $0 }
    END { exit length(core) != 5 || last !~ / SET SQL_NOTES=@OLD_SQL_NOTES / }
  ' && tar -xOzf "$1/state.tar.gz" -- "${required[@]}" >/dev/null
}

rotate() {
  local i path count=0 candidates=("$store"/honeynet-*)
  (( ${#candidates[@]} > keep )) || return 0
  # Newest first. Never count a damaged or foreign copy toward the minimum.
  for ((i=${#candidates[@]}-1; i>=0; i--)); do
    path=${candidates[i]}
    [[ ${path##*/} =~ $name_pattern ]] || continue
    valid_snapshot "$path" "${path##*/}" || continue
    (( ++count > keep )) || continue
    [[ $path < $1 ]] || continue
    rm -- "$path"/{SNAPSHOT,mysql.sql.gz,state.tar.gz,SHA256SUMS}
    rmdir -- "$path"
  done
}

backup() {
  (( $# == 0 )) || fail "usage: backup-honeynet.sh"
  lock_store
  cd /
  local source name output db_kib state_kib budget before special
  local sources=(etc/honeynet var/lib/honeynet/pki var/lib/honeynet-agent etc/systemd/system/honeynet-{server,agent}.service)
  for source in etc/systemd/system/honeynet-{server,agent,pi}.service.d etc/systemd/system/honeynet-pi.service; do
    if [[ -e $source || -L $source ]]; then sources+=("$source"); fi
  done
  for source in "${required[@]}"; do
    [[ -f $source && -s $source ]] || fail "required file missing: /$source"
  done
  special=$(find "${sources[@]}" ! -type d ! -type f -print -quit)
  [[ -z $special ]] || fail "unsupported link or special file in state"
  before=$(sha256sum "${required[@]}")
  db_kib=$(mysql_local mysql --batch --skip-column-names --execute="
    SELECT IF(SUM(table_name IN ('users','nodes','pot_instances','events','alerts') AND table_type='BASE TABLE')=5
      AND SUM(table_type='BASE TABLE' AND COALESCE(engine,'')<>'InnoDB')=0,
      CEIL(SUM(data_length+index_length)/1024),NULL)
    FROM information_schema.tables WHERE table_schema='honeynet'") || fail "database preflight failed"
  [[ $db_kib =~ ^[0-9]+$ ]] || fail "missing core tables or non-InnoDB storage"
  state_kib=$(du -csk --apparent-size "${sources[@]}" | awk 'END {print $1}')
  budget=$(free_kib)
  (( budget > 2*(db_kib + state_kib) + 262144 )) || fail "insufficient space for snapshot"

  name=$(date -u +honeynet-%Y%m%dT%H%M%S%6NZ)
  output=$store/$name
  [[ $name =~ $name_pattern && ! -e $output && ! -L $output ]] || fail "invalid or duplicate snapshot name"
  stage=$(mktemp -d "$store/.partial.XXXXXXXXXX")
  trap 'if [[ -n $stage ]]; then rm -r -- "$stage"; fi' EXIT
  trap 'exit 1' HUP INT TERM
  dump_honeynet 2>/dev/null | (ulimit -f "$budget" && gzip -1 >"$stage/mysql.sql.gz") || fail "database export failed"
  budget=$(free_kib)
  (ulimit -f "$budget" && tar -czf "$stage/state.tar.gz" -- "${sources[@]}") || fail "state export failed"
  [[ $before == "$(sha256sum "${required[@]}")" ]] || fail "critical files changed during export"
  printf 'honeynet-native-v1 %s\n' "$name" >"$stage/SNAPSHOT"
  (cd "$stage" && sha256sum SNAPSHOT mysql.sql.gz state.tar.gz >SHA256SUMS)
  valid_snapshot "$stage" "$name" && check_archives "$stage" || fail "snapshot integrity check failed"
  free_kib >/dev/null
  sync "$stage"/* "$stage"
  mv -T -- "$stage" "$output"
  stage=
  sync "$store"
  rotate "$output"
  echo "PASS backup $name"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then backup "$@"; fi
