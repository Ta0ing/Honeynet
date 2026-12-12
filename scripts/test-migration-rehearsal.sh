#!/usr/bin/env bash
# Local, disposable, loopback-only rehearsal. No deployment credentials or host ports.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
legacy=748865579f493b537bc076ca991f3d7a0e24784d
image=mysql:8.4
pin=$(sed -n 's/.*:-\(clickhouse\/clickhouse-server:[^}]*\)}.*/\1/p' deploy/clickhouse/compose.yaml)
case "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" in
  unix://*) ;;
  *) echo 'Use a local Docker socket for this rehearsal.' >&2; exit 1 ;;
esac
arch=$(docker image inspect --format '{{.Architecture}}' "$image")
docker image inspect --format '{{.Id}} {{.Architecture}}' "$image" "$pin"
work=$(mktemp -d)
db=
ch=
cleanup() {
  set +e
  if [[ -n "$ch" ]]; then docker rm -fv "$ch" >/dev/null; fi
  if [[ -n "$db" ]]; then docker rm -fv "$db" >/dev/null; fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

export GOOS=linux GOARCH="$arch" CGO_ENABLED=0
mkdir "$work/old"
git archive "$legacy" go.mod go.sum internal/config/config.go internal/config/analytics.go \
  internal/store/models.go internal/store/store.go internal/store/event_migration.go | LC_ALL=C tar -xf - -C "$work/old"
cp internal/store/legacy_migration_test.go "$work/old/internal/store/"
echo "Building source store $legacy and current candidate"
(cd "$work/old" && go test -mod=readonly -tags migration_integration -c -o "$work/legacy" ./internal/store)
go test -mod=readonly -tags migration_integration -c -o "$work/candidate" ./internal/store
chmod 755 "$work/legacy" "$work/candidate"

MYSQL_ROOT_PASSWORD=$(openssl rand -hex 16)
MYSQL_PASSWORD=$(openssl rand -hex 16)
REHEARSAL_APP_PASSWORD=$(openssl rand -hex 16)
export MYSQL_ROOT_PASSWORD MYSQL_PASSWORD REHEARSAL_APP_PASSWORD REHEARSAL_MYSQL_PASSWORD="$MYSQL_PASSWORD"
app_hash=$(printf %s "$REHEARSAL_APP_PASSWORD" | openssl dgst -sha256 -r | cut -d ' ' -f 1)
db=$(docker run --pull=never -d --network none --tmpfs /var/lib/mysql \
  -e MYSQL_ROOT_PASSWORD -e MYSQL_DATABASE=fixture -e MYSQL_USER=fixture -e MYSQL_PASSWORD "$image")
ch=$(docker create --pull=never --network "container:$db" --tmpfs /var/lib/clickhouse \
  --tmpfs /var/log/clickhouse-server -e CLICKHOUSE_DB=honeynet_analytics -e CLICKHOUSE_USER=honeynet_migrate \
  -e CLICKHOUSE_PASSWORD="$(openssl rand -hex 16)" -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  -e HONEYPOT_CLICKHOUSE_APP_PASSWORD_SHA256="$app_hash" \
  -e HONEYPOT_CLICKHOUSE_INGEST_PASSWORD_SHA256="$(openssl rand -hex 32)" \
  -e HONEYPOT_CLICKHOUSE_QUERY_PASSWORD_SHA256="$(openssl rand -hex 32)" "$pin")
echo '<clickhouse><backups><allowed_path>/var/lib/clickhouse/backups/</allowed_path></backups></clickhouse>' > "$work/backups.xml"
chmod 644 "$work/backups.xml"
docker cp "$work/backups.xml" "$ch:/etc/clickhouse-server/config.d/rehearsal.xml"
docker start "$ch" >/dev/null
docker cp "$work/legacy" "$db:/legacy"
docker cp "$work/candidate" "$db:/candidate"
docker cp migrations/clickhouse "$ch:/migrations"
docker cp deploy/clickhouse/init/bootstrap.sh "$ch:/bootstrap.sh"
for container in "$db" "$ch"; do docker cp scripts/check-migration.sh "$container:/check.sh"; done

mysql_root() {
  docker exec -i "$db" bash -ec 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -h127.0.0.1 -uroot --batch "$@"' _ "$@"
}
mysql_check() {
  docker exec "$db" bash -ec 'MYSQL_PWD="$MYSQL_PASSWORD" exec bash /check.sh "$1" -uauditor "$2"' _ "$1" "$2"
}
analytics() {
  docker exec "$ch" bash -ec 'exec clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "$1"' _ "$1"
}
bootstrap() {
  docker exec -e HONEYPOT_CLICKHOUSE_MIGRATIONS_DIR=/migrations "$ch" bash /bootstrap.sh
}
analytics_check() {
  docker exec -e REHEARSAL_APP_PASSWORD "$ch" bash -ec \
    'exec bash /check.sh clickhouse --user honeynet_app --password "$REHEARSAL_APP_PASSWORD" --database honeynet_analytics'
}
run_test() {
  docker exec --user 65534:65534 -e REHEARSAL_MYSQL_PASSWORD -e REHEARSAL_APP_PASSWORD \
    -e REHEARSAL_RESTORED="${3:-0}" "$db" "/$1" -test.run "^$2$" -test.timeout 2m -test.v
}
dump() {
  docker exec "$db" bash -ec 'MYSQL_PWD="$MYSQL_PASSWORD" exec mysqldump -ufixture --single-transaction \
    --set-gtid-purged=OFF --no-tablespaces --hex-blob --order-by-primary --skip-comments "$1"' _ "$1"
}
for i in {1..60}; do
  if mysql_root -e 'SELECT 1' >/dev/null 2>&1 && analytics 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 1
done
mysql_root <<SQL
CREATE DATABASE restored;
GRANT ALL ON restored.* TO 'fixture'@'%';
CREATE USER 'auditor'@'localhost' IDENTIFIED BY '$MYSQL_PASSWORD';
GRANT SELECT ON fixture.* TO 'auditor'@'localhost';
GRANT SELECT ON restored.* TO 'auditor'@'localhost';
SQL
analytics 'CREATE DATABASE IF NOT EXISTS honeynet_analytics'
bootstrap
run_test legacy TestLegacyMigrationFixture
analytics "INSERT INTO honeynet_analytics.security_events (event_id,node_id,event_type,event_time,ingested_at,record_version)
  VALUES ('prior','node','fixture',now64(3),now64(3),1)"
mysql_check mysql fixture
if mysql_check mysql-after fixture > "$work/blocked"; then echo 'Old schema passed postflight' >&2; exit 1; fi
grep "^BLOCK"$'\t''idx_event_time' "$work/blocked"
analytics_check
dump fixture > "$work/before.sql"
analytics "BACKUP DATABASE honeynet_analytics TO File('/var/lib/clickhouse/backups/before.zip')"
analytics 'SELECT * FROM honeynet_analytics.security_events FINAL ORDER BY event_id' > "$work/events.tsv"
echo 'Reapplying deployment bootstrap and migrating the populated database'
bootstrap
run_test candidate TestMigrationRehearsal
mysql_check mysql-after fixture
analytics_check
[[ $(analytics 'SELECT count(),uniqExact(event_id) FROM honeynet_analytics.security_events FINAL') == $'5\t5' ]]
[[ $(analytics 'SELECT uniqExactMerge(event_ids) FROM honeynet_analytics.security_events_daily_mv') == 5 ]]

echo 'Restoring both snapshots to separate databases'
mysql_root restored < "$work/before.sql"
dump restored > "$work/after.sql"
cmp "$work/before.sql" "$work/after.sql"
run_test legacy TestLegacyMigrationFixture 1
analytics "RESTORE DATABASE honeynet_analytics AS restored FROM File('/var/lib/clickhouse/backups/before.zip')"
analytics 'SELECT * FROM restored.security_events FINAL ORDER BY event_id' > "$work/restored.tsv"
cmp "$work/events.tsv" "$work/restored.tsv"
[[ $(analytics 'SELECT uniqExactMerge(event_ids) FROM restored.security_events_daily_mv') == 1 ]]
[[ $(analytics 'SELECT count() FROM restored.schema_migrations FINAL') == 2 ]]

# Negative cases run only in the disposable containers, after restore checks.
mysql_root fixture <<'SQL'
UPDATE nodes SET pot_applied_revision=pot_revision, pot_sync_status='synced';
SQL
mysql_check mysql-rollback fixture
mysql_root fixture <<'SQL'
UPDATE nodes SET pot_sync_status='pending';
UPDATE pot_instances SET desired_status='stopped', config=JSON_OBJECT('ai_terminal',true) WHERE port=8081;
INSERT INTO operation_followups(id,owner_id,topic,baseline,current_sample,finished_at)
  VALUES(UUID(),UUID(),'interaction',JSON_OBJECT(),JSON_OBJECT(),NOW());
SQL
if mysql_check mysql-rollback fixture > "$work/blocked"; then echo 'Incompatible rollback passed' >&2; exit 1; fi
for check in guarded_instances interaction_followups unconfirmed_snapshots; do
  grep "^BLOCK"$'\t'"$check"$'\t' "$work/blocked"
done
mysql_root restored <<'SQL'
CREATE INDEX idx_event_time ON events(event_id,ts);
UPDATE pot_instances SET config=JSON_OBJECT('ai_defense','true','ai_chat',true) WHERE port=8082;
UPDATE pot_instances SET config=JSON_OBJECT('ai_terminal',true) WHERE port=8081;
INSERT INTO pot_templates(id,name,yaml,created_by) VALUES(UUID(),'test','capture: { event_type: "web.ai_chat" }',UUID());
INSERT INTO event_migration_checkpoints(name,status) VALUES ('legacy-mysql-events-to-clickhouse-v1','failed');
SQL
if mysql_check mysql restored > "$work/blocked"; then echo 'Unsafe fixture passed preflight' >&2; exit 1; fi
for check in idx_event_time ai_defense_absent_false_true invalid_interaction_settings invalid_checkpoints; do
  grep "^BLOCK"$'\t'"$check"$'\t' "$work/blocked"
done
grep -Fx $'BLOCK\tinvalid_interaction_settings\t2' "$work/blocked"
grep -Fx $'INFO\treview_reserved_event_templates\t1' "$work/blocked"
analytics 'ALTER TABLE honeynet_analytics.schema_migrations DELETE WHERE version=2 SETTINGS mutations_sync=1'
if analytics_check > "$work/blocked"; then echo 'Incomplete schema passed preflight' >&2; exit 1; fi
grep "^BLOCK"$'\t''required_migrations' "$work/blocked"
echo 'PASS: populated migration, retry, restore and preflight rejection'
