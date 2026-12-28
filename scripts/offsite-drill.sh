#!/bin/bash
# Internal transport for offsite.py. Only verified tar input and an independently
# pinned, full Linux package may enter the disposable, offline recovery environment.
set -euo pipefail
umask 077
[[ ( $# == 1 || ( $# == 2 && $2 == --check-agent ) ) && -f $1 && ! -t 0 ]] || exit 2
image=mysql@sha256:7dcddc01f13bab2f15cde676d44d01f61fc9f99fe7785e86196dfc07d358ae2b
socket=$(docker context inspect --format '{{ (index .Endpoints "docker").Host }}')
[[ $socket == unix:///* && -S "${socket#unix://}" ]] || { echo 'Local Docker socket required' >&2; exit 1; }
unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
export DOCKER_HOST="$socket"
pkg=$(basename "$1" .tar.gz)
[[ $pkg =~ ^honeynet-server-([0-9][0-9A-Za-z.+_-]+)-linux-(amd64|arm64)$ ]] || exit 2
version=${BASH_REMATCH[1]}
box=
cleanup() {
  if [[ -n $box ]]; then docker rm -fv "$box" >/dev/null; fi
}
trap cleanup EXIT
trap 'exit 1' INT HUP TERM
box=$(docker run -d --rm --pull never --network none --read-only --log-driver none --pids-limit 256 \
  --memory 2048m --memory-swap 2048m --security-opt no-new-privileges --cap-drop NET_RAW \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --tmpfs /restore:rw,exec,nosuid,nodev,size=640m,mode=0700 \
  --tmpfs /var/lib/mysql:rw,noexec,nosuid,nodev,size=768m \
  --tmpfs /var/lib/honeynet-agent:rw,noexec,nosuid,nodev,size=64m,mode=0700 \
  --tmpfs /run/mysqld:rw,noexec,nosuid,nodev,size=8m \
  --entrypoint sleep "$image" 720)
# No Docker copy, bind mounts, anonymous data volumes or host-side plaintext.
docker exec -i -w /restore "$box" tar -xf - --no-same-owner -- SNAPSHOT SHA256SUMS mysql.sql.gz state.tar.gz
docker exec -i -w /restore "$box" tar -xzf - --strip-components=1 --no-same-owner \
  -- "$pkg/bin/honeynet-server" "$pkg/scripts/backup-honeynet.sh" "$pkg/web/dist" "$pkg/rules/builtin" <"$1"
if [[ ${2:-} == --check-agent ]]; then
  docker exec -i -w /restore "$box" tar -xzf - --strip-components=1 --no-same-owner \
    -- "$pkg/bin/honeynet-agent" "$pkg/templates/web/services" <"$1"
fi

docker exec -i -w /restore "$box" bash -s -- "$version" "${2:-}" <<'RECOVERY'
set -euo pipefail
source scripts/backup-honeynet.sh
step=archive
trap 'echo "Recovery failed during $step" >&2' ERR
for path in /restore /var/lib/mysql /var/lib/honeynet-agent /run/mysqld /tmp; do
  [[ $(stat -f -c %T "$path") == tmpfs ]]
done
sha256sum --status -c SHA256SUMS
check_archives /restore
step=identity
for name in "${required[@]}"; do
  mkdir -p "$(dirname "$name")"
  tar -xOzf state.tar.gz -- "$name" > "$name" 2>/dev/null
  test -s "$name"
done
has_agent_state=0
if [[ $2 == --check-agent ]] || tar -tzf state.tar.gz -- etc/honeynet/builtin-agent.json >/dev/null 2>&1; then
  has_agent_state=1
  for name in "${optional_agent_files[@]}"; do
    mkdir -p "$(dirname "$name")"
    tar -xOzf state.tar.gz -- "$name" > "$name" 2>/dev/null
    test -s "$name"
  done
fi
pki=/restore/var/lib/honeynet/pki
client=/restore/var/lib/honeynet-agent/pki
equal_files() { [[ -s $1 && -s $2 && $(sha256sum < "$1") == "$(sha256sum < "$2")" ]]; }
if (( has_agent_state == 1 )); then
  equal_files "$client/ca.crt" "$pki/ca.crt"
  openssl verify -CAfile "$pki/ca.crt" "$pki/server.crt" "$client/client.crt" >/dev/null 2>&1
  for pair in "$pki/ca" "$pki/server" "$client/client"; do
    openssl pkey -in "$pair.key" -passin pass: -pubout >key.pub 2>/dev/null
    openssl x509 -in "$pair.crt" -noout -pubkey >cert.pub 2>/dev/null
    equal_files key.pub cert.pub
  done
else
  openssl verify -CAfile "$pki/ca.crt" "$pki/server.crt" >/dev/null 2>&1
  for pair in "$pki/ca" "$pki/server"; do
    openssl pkey -in "$pair.key" -passin pass: -pubout >key.pub 2>/dev/null
    openssl x509 -in "$pair.crt" -noout -pubkey >cert.pub 2>/dev/null
    equal_files key.pub cert.pub
  done
fi
echo 'PASS state, server and Agent identities'
step=database
chown mysql:mysql /var/lib/mysql /run/mysqld
server=(mysqld --no-defaults --user=mysql --datadir=/var/lib/mysql --socket=/run/mysqld/mysqld.sock
  --pid-file=/run/mysqld/mysqld.pid --log-error=/tmp/mysql.log --max-allowed-packet=128M
  --skip-networking --mysqlx=OFF --skip-log-bin --event-scheduler=DISABLED --local-infile=OFF
  --secure-file-priv=NULL --performance-schema=OFF --innodb-buffer-pool-size=64M --innodb-redo-log-capacity=32M)
"${server[@]}" --initialize-insecure </dev/null >/dev/null 2>&1
"${server[@]}" --daemonize </dev/null >/dev/null 2>&1
step=import
gzip -dc mysql.sql.gz | mysql_local mysql --batch --binary-mode --skip-reconnect --local-infile=0 \
  --max-allowed-packet=128M >/dev/null 2>&1
step=compare
before=$(gzip -dc mysql.sql.gz | sha256sum)
after=$(dump_honeynet 2>/dev/null | sha256sum)
[[ $before == "$after" ]]
counts=$(mysql_local mysql -NB honeynet -e "SELECT
  (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM nodes),
  (SELECT COUNT(*) FROM pot_instances), (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM alerts)")
[[ $counts =~ ^[0-9]+([[:space:]][0-9]+){4}$ ]]
echo "PASS restored SQL matches exactly (users nodes pots events alerts) $counts"
if [[ $2 == --check-agent ]]; then
  step=agent-scope
  # This optional check is for one built-in node with no active external
  # integrations, upgrade jobs, packet capture, file decoys or AI defense.
  sql() { mysql_local mysql -NB honeynet -e "$1" 2>/dev/null; }
  node=00000000-0000-4000-8000-000000000001
  scope=$(sql "SELECT
    (SELECT COUNT(*) FROM nodes WHERE deleted_at IS NULL AND id<>'$node') +
    (SELECT COUNT(*) FROM upgrade_tasks WHERE status NOT IN ('success','failed','canceled')) +
    (SELECT COUNT(*) FROM node_sense_configs WHERE enabled=1) +
    (SELECT COUNT(*) FROM decoys WHERE deleted_at IS NULL) +
    (SELECT COUNT(*) FROM alert_channels WHERE deleted_at IS NULL AND enabled=1) +
    (SELECT COUNT(*) FROM pot_instances WHERE deleted_at IS NULL AND
      (node_id<>'$node' OR JSON_EXTRACT(config,'$.ai_defense')=true OR JSON_EXTRACT(config,'$.ai_interaction')=true
       OR JSON_EXTRACT(config,'$.ai_chat')=true OR JSON_EXTRACT(config,'$.ai_terminal')=true))")
  [[ $scope == 0 ]] || { echo 'Agent check requires an isolated single-node profile' >&2; exit 1; }
  running=$(sql "SELECT COUNT(*) FROM pot_instances WHERE deleted_at IS NULL AND desired_status='running'")
  [[ $running =~ ^[1-9][0-9]*$ ]]
  # Invalidate stale observations in the disposable copy after comparing the dump.
  sql "UPDATE nodes SET last_heartbeat_at=NULL,health_observation=NULL,status='offline',
     pot_applied_revision=0,pot_sync_status='pending' WHERE id='$node';
     UPDATE pot_instances SET actual_status='unknown' WHERE deleted_at IS NULL AND desired_status='running';"
fi
step=application
export HONEYPOT_DATABASE_DSN='root@unix(/run/mysqld/mysqld.sock)/honeynet?charset=utf8mb4&parseTime=True&loc=Local'
export HONEYPOT_ADDR=127.0.0.1:9443 HONEYPOT_PUBLIC_URL=https://127.0.0.1:9443 HONEYPOT_TLS_ENABLED=true
export HONEYPOT_AGENT_ADDR=127.0.0.1:8443 HONEYPOT_AGENT_PUBLIC_URL=https://127.0.0.1:8443 HONEYPOT_PKI_DIR="$pki"
export HONEYPOT_WEB_DIST=/restore/web/dist HONEYPOT_DETECTION_RULES_DIR=/restore/rules/builtin
export HONEYPOT_AI_ENABLED=false HONEYPOT_THREAT_INTEL_ENABLED=false HONEYPOT_ANALYTICS_ENABLED=false
bin/honeynet-server --config /restore/etc/honeynet/server.yaml </dev/null >/tmp/server.log 2>&1 &
app=$!
trap 'kill "$app" 2>/dev/null || true; wait "$app" || true' EXIT
probe() { curl -qfsS --noproxy '*' --max-time 4 --cacert "$pki/ca.crt" "$@" 2>/dev/null; }
for attempt in {1..90}; do
  kill -0 "$app" 2>/dev/null
  if probe https://127.0.0.1:9443/healthz >/dev/null; then break; fi
  sleep 1
done
step=readiness
for port in 9443 8443; do
  response=$(probe --cert "$client/client.crt" --key "$client/client.key" "https://127.0.0.1:$port/healthz")
  [[ $response == *'"status":"ok"'* && $response == *'"version":"'"$1"'"'* && $response == *'"mysql":{"healthy":true'* ]]
done
probe https://127.0.0.1:9443/ >console.html
equal_files console.html web/dist/index.html
status=$(curl -qsS --noproxy '*' --cacert "$pki/ca.crt" --max-time 4 -o /dev/null -w '%{http_code}' \
  https://127.0.0.1:9443/api/v1/nodes)
[[ $status == 401 ]]
echo "PASS restored $1 HTTPS, Agent TLS, MySQL, web assets and authorization"
if [[ $2 == --check-agent ]]; then
  step=agent
  cp -R "$client" /var/lib/honeynet-agent/
  bin/honeynet-agent --config /restore/etc/honeynet/builtin-agent.json \
    --server https://127.0.0.1:9443 --agent-url https://127.0.0.1:8443 \
    --state-dir /var/lib/honeynet-agent --template-root /restore/templates/web/services \
    </dev/null >/tmp/agent.log 2>&1 &
  agent=$!
  trap 'kill "$agent" "$app" 2>/dev/null || true; wait "$agent" "$app" || true' EXIT
  ready=0
  for attempt in {1..90}; do
    kill -0 "$agent" "$app" 2>/dev/null
    ready=$(sql "SELECT COUNT(*) FROM nodes n JOIN pot_instances p ON p.node_id=n.id
      WHERE n.id='$node' AND n.status='online' AND n.version='$1' AND n.last_heartbeat_at IS NOT NULL
       AND n.pot_sync_status='synced' AND n.pot_applied_revision=n.pot_revision AND n.pot_revision>0
       AND JSON_EXTRACT(n.health_observation,'$.pot_revision')=n.pot_revision
       AND JSON_EXTRACT(n.health_observation,'$.healthy')=true
       AND JSON_EXTRACT(n.health_observation,'$.listener_failed')=false
       AND p.desired_status='running' AND p.actual_status='running' AND p.deleted_at IS NULL")
    [[ $ready == "$running" ]] && break
    sleep 1
  done
  [[ $ready == "$running" ]] || { echo 'Missing fresh isolated Agent receipts' >&2; exit 1; }
  echo "PASS built-in Agent reconnected with original certificate and fresh receipts for $running listeners"
fi
RECOVERY
