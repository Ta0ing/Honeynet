#!/usr/bin/env bash
# Synthetic fixtures only. No host mounts, ports, pulls, credentials or host services.
set -euo pipefail
cd "$(dirname "$0")/.."
case "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" in
  unix://*) ;;
  *) echo 'Use a local Docker socket.' >&2; exit 1 ;;
esac
image=mysql:8.4
# The MySQL image lacks flock. Copy only util-linux flock from this cached image.
utilities=$(sed -n 's/.*:-\(clickhouse\/clickhouse-server:[^}]*\)}.*/\1/p' deploy/clickhouse/compose.yaml)
source_db=
target=
tools=
cleanup() {
  set +e
  for container in "$target" "$source_db" "$tools"; do
    if [[ -n $container ]]; then docker container rm --force --volumes "$container" >/dev/null; fi
  done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
tools=$(docker create --pull=never --network none --entrypoint true "$utilities")
source_db=$(docker run -d --pull=never --network none --tmpfs /var/lib/mysql \
  -e MYSQL_ALLOW_EMPTY_PASSWORD=yes "$image" --skip-networking --mysqlx=OFF --socket=/run/mysqld/mysqld.sock)
copy_scripts() {
  docker cp "$tools:/usr/bin/flock" - | docker exec -i "$1" tar -xf - -C /usr/bin
  docker cp scripts/backup-honeynet.sh "$1:/backup-honeynet.sh"
  docker cp scripts/verify-backup.sh "$1:/verify-backup.sh"
}
copy_scripts "$source_db"
if docker exec --user 65534:65534 "$source_db" /backup-honeynet.sh 2>/dev/null; then exit 1; fi

docker exec -i "$source_db" bash -seu <<'SOURCE'
source /backup-honeynet.sh
for attempt in {1..90}; do
  if [[ -s /run/mysqld/mysqld.pid && $(</run/mysqld/mysqld.pid) == 1 ]] &&
     mysql_local mysql -e 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 1
done
mysql_local mysql <<'SQL'
CREATE DATABASE honeynet CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE honeynet;
CREATE TABLE users(id INT PRIMARY KEY, value TEXT);
CREATE TABLE nodes(id INT PRIMARY KEY, state JSON);
CREATE TABLE pot_instances(id INT PRIMARY KEY, config JSON);
CREATE TABLE events(id INT PRIMARY KEY, payload BLOB);
CREATE TABLE alerts(id INT PRIMARY KEY, ts DATETIME(3));
INSERT INTO users VALUES (1,'synthetic-secret');
INSERT INTO nodes VALUES (1,JSON_OBJECT('revision', 17));
INSERT INTO pot_instances VALUES (1,JSON_OBJECT('ai_defense', false));
INSERT INTO events VALUES (1,0x000AFF);
INSERT INTO alerts VALUES (1,'2026-12-12 01:02:03.456');
SQL
mkdir -p /var/backups /etc/systemd/system/honeynet-server.service.d /root/honeynet/backup
echo keep >/root/honeynet/backup/before
for file in "${required[@]}" etc/systemd/system/honeynet-server.service.d/override.conf var/lib/honeynet-agent/pending-events.json; do
  mkdir -p "$(dirname "$file")"
  echo synthetic-secret >"$file"
done
blocked() {
  if "$@" >/tmp/result 2>&1; then echo "Expected rejection: $*"; exit 1; fi
  ! grep -q synthetic-secret /tmp/result
}
/backup-honeynet.sh
original=("$store"/honeynet-*)
first=${original[0]##*/}
echo "$first" >/tmp/first
/verify-backup.sh --check-only "$first"
tar -xOzf "$store/$first/state.tar.gz" etc/systemd/system/honeynet-server.service.d/override.conf \
  var/lib/honeynet-agent/pending-events.json | grep synthetic-secret >/dev/null
blocked /verify-backup.sh --check-only "../$first"
chmod 0755 "$store"
blocked /backup-honeynet.sh
chmod 0700 "$store"
mkdir "$store/before"
ln -s /root/honeynet/backup "$store/honeynet-20000101T010101000000Z"
bad=$store/honeynet-20010101T010101000000Z
cp -a "$store/$first" "$bad"
echo "honeynet-native-v1 ${bad##*/}" >"$bad/SNAPSHOT"
(cd "$bad"; sha256sum SNAPSHOT mysql.sql.gz state.tar.gz >SHA256SUMS)
echo damaged >>"$bad/state.tar.gz"
blocked /verify-backup.sh --check-only "${bad##*/}"

# Hold a writer in the middle of an export and then fail its pipeline.
cat >/usr/sbin/mysqldump <<'FAKE'
#!/bin/bash
echo partial
touch /tmp/exporting
while [[ ! -e /tmp/release ]]; do sleep .1; done
exit 1
FAKE
chmod +x /usr/sbin/mysqldump
/backup-honeynet.sh >/tmp/writer 2>&1 &
writer=$!
for attempt in {1..100}; do [[ ! -e /tmp/exporting ]] || break; sleep .1; done
[[ -e /tmp/exporting ]]
blocked /backup-honeynet.sh
blocked /verify-backup.sh --check-only
touch /tmp/release
if wait "$writer"; then exit 1; fi
printf '#!/bin/sh\nexit 0\n' >/usr/sbin/mysqldump
blocked /backup-honeynet.sh
grep -q 'snapshot integrity check failed' /tmp/result
rm /usr/sbin/mysqldump
printf '#!/bin/sh\necho "disk 10 9 1 90%% /"\n' >/usr/sbin/df
chmod +x /usr/sbin/df
blocked /backup-honeynet.sh
blocked /verify-backup.sh
rm /usr/sbin/df
mv /var/lib/honeynet/pki/ca.key /tmp/key
blocked /backup-honeynet.sh
mv /tmp/key /var/lib/honeynet/pki/ca.key
[[ -z $(find "$store" -name '.partial.*') ]]
/verify-backup.sh --check-only "$first"

# All later backups contain one additional row. Keep a pre-change snapshot
# outside the managed set for the independent restore and rollback checks.
mkdir /var/backups/old
cp -a "$store/$first" /var/backups/old/
mysql_local mysql -e "INSERT INTO honeynet.users VALUES (2,'later')"
for i in {1..7}; do /backup-honeynet.sh; done
remaining=("$store"/honeynet-*)
[[ ${#remaining[@]} == 9 && ! -e $store/$first && -e $bad/state.tar.gz && -d $store/before ]]
[[ -L $store/honeynet-20000101T010101000000Z && $(</root/honeynet/backup/before) == keep ]]
/verify-backup.sh --check-only
echo 'PASS retention, concurrent writer, interrupted export, space and access checks'
SOURCE

# Docker provides the second filesystem and network namespace. Emulate only
# systemd's bind mapping with aliases to the empty paths of a fresh container.
for scenario in old mismatch; do
  target=$(docker run -d --pull=never --network none --tmpfs /var/lib/mysql --memory=768m \
    --cpus=0.8 --entrypoint sleep "$image" infinity)
  copy_scripts "$target"
  docker exec "$source_db" tar -cC /var/backups/old . | docker exec -i "$target" bash -ec \
    'mkdir -p /var/backups/honeynet; tar -xC /var/backups/honeynet; chmod 0700 /var/backups/honeynet'
  docker exec -i "$target" bash -seu -- "$scenario" <<'TARGET'
source /backup-honeynet.sh
install -d -o mysql -g mysql -m 0700 /var/lib/mysql /run/mysqld /var/log/mysql
cat >/usr/sbin/systemd-run <<'SHIM'
#!/bin/bash
set -eu
[[ $* == *PrivateNetwork=yes* && $* == *ProtectSystem=strict* && $* == *BindPaths=* ]]
while [[ $1 == --* ]]; do shift; done
[[ $1 == /bin/bash && $5 == /var/backups/honeynet/.restore.* ]]
if [[ -e /tmp/map ]]; then
  for binding in data:/var/lib/mysql run:/run/mysqld log:/var/log/mysql; do
    rmdir "$5/${binding%:*}"
    ln -s "${binding#*:}" "$5/${binding%:*}"
  done
fi
exec "$@"
SHIM
chmod +x /usr/sbin/systemd-run
if /verify-backup.sh >/tmp/guard 2>&1; then exit 1; fi
grep -q 'missing isolated mount' /tmp/guard
[[ -z $(find /var/lib/mysql -mindepth 1 -print -quit) ]]
touch /tmp/map
echo keep >/var/lib/mysql/sentinel
if /verify-backup.sh >/tmp/guard 2>&1; then exit 1; fi
grep -q 'expected empty isolated mount' /tmp/guard
[[ $(</var/lib/mysql/sentinel) == keep ]]
rm /var/lib/mysql/sentinel
if [[ $1 == old ]]; then
  /verify-backup.sh
else
  cd "$store"/honeynet-*
  gzip -dc mysql.sql.gz | sed "/^USE /a SET @fixture='synthetic-secret';" | gzip >/tmp/changed.gz
  cat /tmp/changed.gz >mysql.sql.gz
  sha256sum SNAPSHOT mysql.sql.gz state.tar.gz >SHA256SUMS
  if /verify-backup.sh >/tmp/report 2>&1; then exit 1; fi
  grep -q 'differs from the snapshot' /tmp/report
  ! grep -q synthetic-secret /tmp/report
fi
[[ ! -e /run/mysqld/mysqld.sock && -z $(find "$store" -name '.restore.*') ]]
TARGET
  docker container rm --force --volumes "$target" >/dev/null
  target=
done
[[ $(docker exec "$source_db" mysql --no-defaults --socket=/run/mysqld/mysqld.sock -NBe \
  'SELECT COUNT(*) FROM honeynet.users') == 2 ]]
echo 'PASS private mount guard, historical restore, data mismatch and source preservation'
