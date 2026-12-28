#!/bin/bash -p
# Native Linux deployment: local MySQL via root's Unix socket by default,
# with server.yaml-driven DB name/DSN fallback and optional built-in Agent files.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset TAR_OPTIONS GZIP
shopt -s nullglob dotglob

store=/var/backups/honeynet
status_file=$store/backup-status.json
status_public_file=${BACKUP_STATUS_PUBLIC_FILE:-/var/lib/honeynet/backup-status.json}
backup_status_enabled=0
backup_status_written=0
backup_last_error=
stage=
server_config=/etc/honeynet/server.yaml
name_pattern='^honeynet-[0-9]{8}T[0-9]{12}Z$'
keep=7
required=(
  etc/honeynet/server.yaml
  var/lib/honeynet/pki/{ca.crt,ca.key,server.crt,server.key}
  etc/systemd/system/honeynet-server.service
)
portable_required=(
  etc/honeynet/server.yaml
  var/lib/honeynet/pki/{ca.crt,ca.key,server.crt,server.key}
)
optional_agent_files=(
  etc/honeynet/builtin-agent.json
  var/lib/honeynet-agent/pki/{ca.crt,client.crt,client.key}
  etc/systemd/system/honeynet-agent.service
)
vault_dir=var/lib/honeynet/vault
vault_key=var/lib/honeynet/vault/master.key
web_bundles_dir=var/lib/honeynet/web-bundles
db_use_root_socket=1
db_proto=unix
db_host=
db_port=
db_socket=/run/mysqld/mysqld.sock
db_user=root
db_pass=
db_name=honeynet

sanitize_text() {
  local line=${1:-}
  line=${line//$'\r'/}
  line=${line//$'\n'/ }
  line=$(printf '%s' "$line" | tr -cd '[:print:]')
  if [[ -n ${db_pass:-} ]]; then
    line=${line//"$db_pass"/[REDACTED]}
  fi
  printf '%s' "$line" | sed -E \
    -e 's/([Mm][Yy][Ss][Qq][Ll]_[Pp][Ww][Dd]=)[^[:space:]]+/\1[REDACTED]/g' \
    -e 's/([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd][[:space:]]*[:=][[:space:]]*)[^[:space:]",;]+/\1[REDACTED]/g' \
    -e 's/([Pp][Aa][Ss][Ss][Ww][Dd][[:space:]]*[:=][[:space:]]*)[^[:space:]",;]+/\1[REDACTED]/g' \
    -e 's/([Ii][Dd][Ee][Nn][Tt][Ii][Ff][Ii][Ee][Dd] [Bb][Yy][[:space:]]+)('\''[^'\'']*'\''|"[^"]*"|[^[:space:];]+)/\1[REDACTED]/g'
}

json_escape_str() {
  printf '%s' "${1:-}" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

status_json_field() {
  local key=$1 file=$2
  [[ -f $file && ! -L $file ]] || return 0
  awk -v k="$key" '
    match($0, "\"" k "\":[[:space:]]*\"[^\"]*\"") {
      s = substr($0, RSTART, RLENGTH)
      sub(/^[^:]*:[[:space:]]*"/, "", s)
      sub(/"$/, "", s)
      print s
      exit
    }
    match($0, "\"" k "\":[[:space:]]*[0-9]+") {
      s = substr($0, RSTART, RLENGTH)
      sub(/^[^:]*:[[:space:]]*/, "", s)
      print s
      exit
    }
  ' "$file"
}

mirror_backup_status() {
  local payload=$1 pub_dir pub_tmp
  [[ -n ${status_public_file:-} ]] || return 0
  pub_dir=${status_public_file%/*}
  [[ -n $pub_dir && $status_public_file == /* && -d $pub_dir && ! -L $pub_dir ]] || return 0
  [[ ! -L $status_public_file ]] || return 0
  pub_tmp=$(mktemp "$pub_dir/.backup-status.XXXXXXXXXX" 2>/dev/null) || return 0
  if ! printf '%s' "$payload" >"$pub_tmp" 2>/dev/null; then
    rm -f -- "$pub_tmp" 2>/dev/null || true
    return 0
  fi
  if getent group honeynet >/dev/null 2>&1; then
    if chown root:honeynet "$pub_tmp" 2>/dev/null && chmod 0640 "$pub_tmp" 2>/dev/null && mv -fT -- "$pub_tmp" "$status_public_file" 2>/dev/null; then
      return 0
    fi
  elif [[ -n ${BACKUP_STATUS_PUBLIC_FILE:-} ]]; then
    if chmod 0640 "$pub_tmp" 2>/dev/null && mv -fT -- "$pub_tmp" "$status_public_file" 2>/dev/null; then
      return 0
    fi
  fi
  rm -f -- "$pub_tmp" 2>/dev/null || true
  return 0
}

write_backup_status() {
  local state=$1 detail=${2:-} now_epoch now_iso
  local last_success_epoch=0 last_success_at= last_snapshot=
  local last_failure_epoch=0 last_failure_at= err_msg= proto=${db_proto:-unknown} tmp=
  local public_payload=
  [[ -d $store && ! -L $store ]] || return 0
  [[ $proto == unix || $proto == tcp ]] || proto=unknown
  now_epoch=$(date -u +%s)
  now_iso=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if [[ -f $status_file && ! -L $status_file ]]; then
    last_success_epoch=$(status_json_field last_success_epoch "$status_file")
    last_success_at=$(status_json_field last_success_at "$status_file")
    last_snapshot=$(status_json_field last_snapshot "$status_file")
    last_failure_epoch=$(status_json_field last_failure_epoch "$status_file")
    last_failure_at=$(status_json_field last_failure_at "$status_file")
  fi
  [[ $last_success_epoch =~ ^[0-9]+$ ]] || last_success_epoch=0
  [[ $last_failure_epoch =~ ^[0-9]+$ ]] || last_failure_epoch=0
  [[ $last_success_at =~ ^[0-9T:Z-]*$ ]] || last_success_at=
  [[ $last_failure_at =~ ^[0-9T:Z-]*$ ]] || last_failure_at=
  [[ -z $last_snapshot || $last_snapshot =~ $name_pattern ]] || last_snapshot=
  if [[ $state == ok ]]; then
    last_success_epoch=$now_epoch
    last_success_at=$now_iso
    if [[ $detail =~ $name_pattern ]]; then last_snapshot=$detail; fi
    err_msg=
  else
    last_failure_epoch=$now_epoch
    last_failure_at=$now_iso
    err_msg=$(sanitize_text "$detail")
    err_msg=${err_msg:0:160}
    err_msg=$(json_escape_str "$err_msg")
  fi
  tmp=$(mktemp "$store/.status.XXXXXXXXXX") || return 0
  if ! chmod 0600 "$tmp" || \
     ! printf '{"status":"%s","last_attempt_epoch":%s,"last_attempt_at":"%s","last_success_epoch":%s,"last_success_at":"%s","last_failure_epoch":%s,"last_failure_at":"%s","last_snapshot":"%s","db_proto":"%s","error":"%s"}\n' \
       "$state" "$now_epoch" "$now_iso" "$last_success_epoch" "$last_success_at" \
       "$last_failure_epoch" "$last_failure_at" "$last_snapshot" "$proto" "$err_msg" >"$tmp" || \
     ! mv -fT -- "$tmp" "$status_file"; then
    rm -f -- "$tmp"
    return 0
  fi
  public_payload=$(printf '{"status":"%s","last_attempt_epoch":%s,"last_attempt_at":"%s","last_success_epoch":%s,"last_success_at":"%s","last_failure_epoch":%s,"last_failure_at":"%s","last_snapshot":"%s","db_proto":"%s","error":""}\n' \
    "$state" "$now_epoch" "$now_iso" "$last_success_epoch" "$last_success_at" \
    "$last_failure_epoch" "$last_failure_at" "$last_snapshot" "$proto")
  mirror_backup_status "$public_payload" || true
}

backup_exit_handler() {
  local rc=$?
  if [[ -n ${stage:-} && -d $stage ]]; then rm -r -- "$stage"; fi
  if (( rc != 0 && ${backup_status_enabled:-0} == 1 && ${backup_status_written:-0} == 0 )); then
    backup_status_written=1
    write_backup_status failed "${backup_last_error:-backup exited with status $rc}" || true
  fi
}

fail() {
  backup_last_error="$*"
  if (( ${backup_status_enabled:-0} == 1 && ${backup_status_written:-0} == 0 )); then
    backup_status_written=1
    write_backup_status failed "$backup_last_error" || true
  fi
  echo "Honeynet backup: $*" >&2
  exit 1
}

emit_sanitized_stderr() {
  local file=$1 label=${2:-stderr} count=0 line
  [[ -f $file && -s $file ]] || return 0
  while IFS= read -r line && (( count < 20 )); do
    line=$(sanitize_text "$line")
    [[ -n $line ]] || continue
    printf 'Honeynet backup: %s: %.240s\n' "$label" "$line" >&2
    count=$((count + 1))
  done <"$file"
}

yaml_scalar_from_config() {
  local section=$1 key=$2 file=$3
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

parse_mysql_dsn() {
  local raw_dsn=$1 parsed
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
  db_user=$(printf '%s\n' "$parsed" | sed -n 's/^user=//p' | sed -n '1p')
  db_pass=$(printf '%s\n' "$parsed" | sed -n 's/^pass=//p' | sed -n '1p')
  db_proto=$(printf '%s\n' "$parsed" | sed -n 's/^proto=//p' | sed -n '1p')
  db_host=$(printf '%s\n' "$parsed" | sed -n 's/^host=//p' | sed -n '1p')
  db_port=$(printf '%s\n' "$parsed" | sed -n 's/^port=//p' | sed -n '1p')
  db_socket=$(printf '%s\n' "$parsed" | sed -n 's/^sock=//p' | sed -n '1p')
  db_name=$(printf '%s\n' "$parsed" | sed -n 's/^db=//p' | sed -n '1p')
}

configure_db_from_server_yaml() {
  db_use_root_socket=1
  db_proto=unix
  db_host=
  db_port=
  db_socket=/run/mysqld/mysqld.sock
  db_user=root
  db_pass=
  db_name=honeynet
  [[ -f $server_config && ! -L $server_config ]] || return 0
  local dsn
  dsn=$(yaml_scalar_from_config database dsn "$server_config")
  [[ -n $dsn ]] || return 0
  if ! parse_mysql_dsn "$dsn"; then
    fail "unable to parse database.dsn in $server_config"
  fi
  [[ $db_name =~ ^[A-Za-z0-9_$-]+$ ]] || fail "invalid database name in $server_config"
  if [[ $db_proto == unix && ${db_socket:-/run/mysqld/mysqld.sock} == /run/mysqld/mysqld.sock ]]; then
    db_use_root_socket=1
    return 0
  fi
  if [[ $db_proto == tcp && ( $db_host == 127.0.0.1 || $db_host == localhost || $db_host == ::1 ) && -S /run/mysqld/mysqld.sock ]]; then
    if env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C mysql --no-defaults \
      --protocol=SOCKET --socket=/run/mysqld/mysqld.sock --user=root \
      --batch --skip-column-names --execute='SELECT 1' >/dev/null 2>&1; then
      db_use_root_socket=1
      return 0
    fi
  fi
  db_use_root_socket=0
}

configure_paths_from_server_yaml() {
  vault_dir=var/lib/honeynet/vault
  vault_key=$vault_dir/master.key
  web_bundles_dir=var/lib/honeynet/web-bundles
  [[ -f $server_config && ! -L $server_config ]] || return 0
  local cfg_vault_dir cfg_web_bundles_dir
  cfg_vault_dir=$(yaml_scalar_from_config vault dir "$server_config" || true)
  if [[ -n $cfg_vault_dir ]]; then
    [[ $cfg_vault_dir == /* && $cfg_vault_dir != / && ! $cfg_vault_dir =~ (^|/)\.\.(/|$) ]] || \
      fail "invalid vault.dir in $server_config"
    vault_dir=${cfg_vault_dir#/}
    vault_dir=${vault_dir%/}
    vault_key=$vault_dir/master.key
  fi
  cfg_web_bundles_dir=$(yaml_scalar_from_config web_bundles dir "$server_config" || true)
  if [[ -n $cfg_web_bundles_dir ]]; then
    [[ $cfg_web_bundles_dir == /* && $cfg_web_bundles_dir != / && ! $cfg_web_bundles_dir =~ (^|/)\.\.(/|$) ]] || \
      fail "invalid web_bundles.dir in $server_config"
    web_bundles_dir=${cfg_web_bundles_dir#/}
    web_bundles_dir=${web_bundles_dir%/}
  fi
}

lock_store() {
  (( EUID == 0 )) || fail "root required"
  [[ $(realpath -m "$store") == "$store" ]] || fail "unsafe backup path"
  if [[ ! -e $store ]]; then mkdir -m 0700 "$store"; fi
  [[ -d $store && $(stat -c %u:%g:%a "$store") == 0:0:700 ]] || fail "expected $store owned by root:root, mode 0700"
  exec 9<"$store"
  flock -n 9 || fail "another backup or verification is running"
}

prune_stale_dirs() {
  local pattern=$1 entry base
  for entry in "$store"/$pattern; do
    [[ -d $entry && ! -L $entry ]] || continue
    base=${entry##*/}
    [[ $base == .partial.* || $base == .restore.* ]] || continue
    [[ $(stat -c %u:%g:%a "$entry") == 0:0:700 ]] || continue
    rm -rf --one-file-system -- "$entry"
  done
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
  local env_args=(PATH="$PATH" HOME=/nonexistent LC_ALL=C)
  if [[ ${db_use_root_socket:-1} == 1 ]]; then
    env -i "${env_args[@]}" "$client" --no-defaults \
      --protocol=SOCKET --socket=/run/mysqld/mysqld.sock --user=root "$@"
  elif [[ ${db_proto:-unix} == tcp ]]; then
    if [[ -n ${db_pass:-} ]]; then env_args+=(MYSQL_PWD="$db_pass"); fi
    local args=(--no-defaults --protocol=TCP -h "$db_host")
    if [[ -n ${db_port:-} ]]; then args+=(-P "$db_port"); fi
    args+=(-u "$db_user" "$@")
    env -i "${env_args[@]}" "$client" "${args[@]}"
  else
    if [[ -n ${db_pass:-} ]]; then env_args+=(MYSQL_PWD="$db_pass"); fi
    local sock=${db_socket:-/run/mysqld/mysqld.sock}
    env -i "${env_args[@]}" "$client" --no-defaults \
      --protocol=SOCKET --socket="$sock" -u "$db_user" "$@"
  fi
}

dump_honeynet() {
  local target_db=${db_name:-honeynet}
  [[ $target_db =~ ^[A-Za-z0-9_$-]+$ ]] || fail "invalid database name"
  mysql_local mysqldump --single-transaction --quick --skip-lock-tables --no-tablespaces \
    --routines --events --triggers --set-gtid-purged=OFF --hex-blob --default-character-set=utf8mb4 \
    --max-allowed-packet=128M --skip-column-statistics --skip-comments --order-by-primary --databases "$target_db"
}

# The manifest is data, never a source of filenames, commands or settings.
valid_snapshot() {
  local path=$1 name=$2 file hashes marker
  [[ -d $path && ! -L $path && $(stat -c %u:%g:%a "$path") == 0:0:700 ]] || return 1
  local members=("$path"/*)
  (( ${#members[@]} == 4 )) || return 1
  for file in "$path"/{SNAPSHOT,mysql.sql.gz,state.tar.gz,SHA256SUMS}; do
    [[ -f $file && ! -L $file && -s $file && $(stat -c %u:%g:%a:%h "$file") == 0:0:600:1 ]] || return 1
  done
  marker=$(<"$path/SNAPSHOT")
  [[ $marker == "honeynet-native-v1 $name" || $marker == "honeynet-portable-v1 $name" ]] || return 1
  hashes=$(cd "$path" && sha256sum SNAPSHOT mysql.sql.gz state.tar.gz) || return 1
  [[ $hashes == "$(<"$path/SHA256SUMS")" ]]
}

check_archives() {
  local marker format
  marker=$(<"$1/SNAPSHOT")
  format=${marker%% *}
  # Reading to EOF checks the gzip CRC as well as the dump's essential DDL,
  # v1.1 core table groups (when present), and footer.
  gzip -dc "$1/mysql.sql.gz" | awk '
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
  ' || return 1
  if [[ $format == honeynet-portable-v1 ]]; then
    tar -tzf "$1/state.tar.gz" >/dev/null || return 1
    tar -xOzf "$1/state.tar.gz" -- "${portable_required[@]}" >/dev/null || return 1
  else
    tar -xOzf "$1/state.tar.gz" -- "${required[@]}" >/dev/null || return 1
  fi
  if tar -tzf "$1/state.tar.gz" -- etc/honeynet/builtin-agent.json >/dev/null 2>&1; then
    tar -xOzf "$1/state.tar.gz" -- "${optional_agent_files[@]}" >/dev/null || return 1
  fi
  if tar -tzf "$1/state.tar.gz" -- "$vault_key" >/dev/null 2>&1; then
    (( $(tar -xOzf "$1/state.tar.gz" -- "$vault_key" | wc -c) > 0 )) || return 1
  fi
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
  backup_status_enabled=1
  backup_status_written=0
  backup_last_error=
  stage=
  trap backup_exit_handler EXIT
  trap 'exit 1' HUP INT TERM
  prune_stale_dirs '.partial.*'
  cd /
  configure_db_from_server_yaml
  configure_paths_from_server_yaml
  local source name output db_kib state_kib budget before special vault_blobs err_file
  local max_vault_mib=${BACKUP_MAX_VAULT_MIB:-256} max_vault_kib vault_blob_kib=0 shard
  local vault_shards=()
  [[ $max_vault_mib =~ ^[0-9]+$ ]] || fail "invalid BACKUP_MAX_VAULT_MIB: $max_vault_mib"
  max_vault_kib=$((max_vault_mib * 1024))
  local has_builtin=0
  local sources=(etc/honeynet var/lib/honeynet/pki etc/systemd/system/honeynet-server.service)
  local critical=("${required[@]}")
  if [[ -e $web_bundles_dir || -L $web_bundles_dir ]]; then
    sources+=("$web_bundles_dir")
  fi
  if [[ -e etc/honeynet/builtin-agent.json || -L etc/honeynet/builtin-agent.json ]]; then
    has_builtin=1
    sources+=(var/lib/honeynet-agent etc/systemd/system/honeynet-agent.service)
    critical+=("${optional_agent_files[@]}")
  else
    for source in var/lib/honeynet-agent etc/systemd/system/honeynet-agent.service; do
      if [[ -e $source || -L $source ]]; then sources+=("$source"); fi
    done
  fi
  for source in etc/systemd/system/honeynet-{server,agent,pi}.service.d etc/systemd/system/honeynet-pi.service; do
    if [[ -e $source || -L $source ]]; then sources+=("$source"); fi
  done
  for source in "${required[@]}"; do
    [[ -f $source && -s $source ]] || fail "required file missing: /$source"
  done
  if (( has_builtin == 1 )); then
    for source in "${optional_agent_files[@]}"; do
      [[ -f $source && -s $source ]] || fail "required built-in agent file missing: /$source"
    done
  fi
  # Back up the artifact vault master key, metadata files, and vault/<xx> *.hnv
  # blob shards when total shard size is <= BACKUP_MAX_VAULT_MIB (default 256)
  # or BACKUP_INCLUDE_VAULT_BLOBS=1.
  if [[ -e $vault_key || -L $vault_key ]]; then
    [[ -f $vault_key && ! -L $vault_key && -s $vault_key ]] || fail "invalid vault master key: /$vault_key"
    sources+=("$vault_key")
    critical+=("$vault_key")
  elif [[ -d $vault_dir ]]; then
    vault_blobs=$(find "$vault_dir" -mindepth 1 -maxdepth 1 -type d -name '[0-9a-f][0-9a-f]' -print -quit)
    [[ -z $vault_blobs ]] || fail "vault blobs exist without /$vault_key"
  fi
  if [[ -d $vault_dir ]]; then
    for source in "$vault_dir"/*.json "$vault_dir"/*.meta "$vault_dir"/*.yaml; do
      if [[ -f $source && ! -L $source ]]; then sources+=("$source"); fi
    done
    for shard in "$vault_dir"/[0-9a-f][0-9a-f]; do
      if [[ -d $shard || -L $shard ]]; then vault_shards+=("$shard"); fi
    done
    if (( ${#vault_shards[@]} > 0 )); then
      vault_blob_kib=$(du -csk --apparent-size "${vault_shards[@]}" | awk 'END {print $1}')
      [[ $vault_blob_kib =~ ^[0-9]+$ ]] || vault_blob_kib=0
      if [[ ${BACKUP_INCLUDE_VAULT_BLOBS:-0} == 1 ]] || (( vault_blob_kib <= max_vault_kib )); then
        sources+=("${vault_shards[@]}")
      else
        echo "Honeynet backup: skipping vault blobs (${vault_blob_kib} KiB > ${max_vault_kib} KiB; set BACKUP_INCLUDE_VAULT_BLOBS=1 to force)" >&2
      fi
    fi
  fi
  special=$(find "${sources[@]}" ! -type d ! -type f -print -quit)
  [[ -z $special ]] || fail "unsupported link or special file in state"
  before=$(sha256sum "${critical[@]}")
  db_kib=$(mysql_local mysql --batch --skip-column-names --execute="
    SELECT IF(SUM(table_name IN ('users','nodes','pot_instances','events','alerts') AND table_type='BASE TABLE')=5
      AND (SUM(table_name IN ('operation_followups','coverage_scopes','incidents','incident_alerts','asset_markers','asset_marker_hits') AND table_type='BASE TABLE') IN (0,6))
      AND (SUM(table_name IN ('attack_episodes','attacker_dossiers','web_bundles','response_leases','action_proposals','delegation_tokens','server_instances','server_leases','server_command_outboxes','console_broadcast_logs') AND table_type='BASE TABLE') IN (0,10))
      AND (SUM(table_name IN ('dark_ip_leases','bgp_peers','network_domains','canary_breadcrumbs','response_policies') AND table_type='BASE TABLE') IN (0,5))
      AND (SUM(table_name IN ('security_reports','report_schedules') AND table_type='BASE TABLE') IN (0,2))
      AND SUM(table_type='BASE TABLE' AND COALESCE(engine,'')<>'InnoDB')=0,
      CEIL(SUM(data_length+index_length)/1024),NULL)
    FROM information_schema.tables WHERE table_schema='$db_name'") || fail "database preflight failed"
  [[ $db_kib =~ ^[0-9]+$ ]] || fail "missing core tables, incomplete wave schema group, or non-InnoDB storage"
  state_kib=$(du -csk --apparent-size "${sources[@]}" | awk 'END {print $1}')
  budget=$(free_kib)
  (( budget > 2*(db_kib + state_kib) + 262144 )) || fail "insufficient space for snapshot"

  name=$(date -u +honeynet-%Y%m%dT%H%M%S%6NZ)
  output=$store/$name
  [[ $name =~ $name_pattern && ! -e $output && ! -L $output ]] || fail "invalid or duplicate snapshot name"
  stage=$(mktemp -d "$store/.partial.XXXXXXXXXX")
  err_file=$(mktemp "$stage/.stderr.XXXXXXXXXX")
  if ! dump_honeynet 2>"$err_file" | (ulimit -f "$budget" && gzip -1 >"$stage/mysql.sql.gz"); then
    emit_sanitized_stderr "$err_file" "mysqldump stderr"
    fail "database export failed"
  fi
  rm -f -- "$err_file"
  budget=$(free_kib)
  (ulimit -f "$budget" && tar -czf "$stage/state.tar.gz" -- "${sources[@]}") || fail "state export failed"
  [[ $before == "$(sha256sum "${critical[@]}")" ]] || fail "critical files changed during export"
  printf 'honeynet-native-v1 %s\n' "$name" >"$stage/SNAPSHOT"
  (cd "$stage" && sha256sum SNAPSHOT mysql.sql.gz state.tar.gz >SHA256SUMS)
  valid_snapshot "$stage" "$name" && check_archives "$stage" || fail "snapshot integrity check failed"
  free_kib >/dev/null
  sync "$stage"/* "$stage"
  mv -T -- "$stage" "$output"
  stage=
  sync "$store"
  rotate "$output"
  backup_status_written=1
  write_backup_status ok "$name"
  echo "PASS backup $name"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then backup "$@"; fi
