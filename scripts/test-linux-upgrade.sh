#!/bin/sh
# Run real Agent replacements on an isolated loopback network. Set
# WITH_CLICKHOUSE=1 to also test the deployed analytics schema and app role.
# WITH_SUSTAINED=1 selects the standalone two-minute MySQL delivery test.
set -eu
cd "$(dirname "$0")/.."
image=mysql:8.4
if [ "${WITH_SUSTAINED:-0}" = 1 ]; then
  case "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" in
    unix://*) ;;
    *) echo 'Use a local Docker socket.' >&2; exit 1 ;;
  esac
  UPGRADE_TEST_RUN='^TestLinuxAgentUpgrade$/^sustained_delivery$'
  set -- --pull=never --cpus=2 --memory=3g --memory-swap=3g --mount type=volume,dst=/var/lib/mysql
else
  set -- --tmpfs /var/lib/mysql
fi
arch=$(docker image inspect --format '{{.Architecture}}' "$image")
build=$(mktemp -d)
container=
analytics=
cleanup() {
  set +e
  if [ -n "$analytics" ]; then docker rm -fv "$analytics" >/dev/null; fi
  if [ -n "$container" ]; then docker rm -fv "$container" >/dev/null; fi
  rm -rf "$build"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

export CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
if [ "${WITH_SUSTAINED:-0}" != 1 ]; then
  go build -trimpath -o "$build/guard" ./cmd/agent-guard
  go build -trimpath -ldflags '-X main.version=1.0.0' -o "$build/old" ./cmd/agent
  go build -trimpath -ldflags '-X main.version=2.0.0' -o "$build/honeynet-agent-linux-$arch" ./cmd/agent
fi
go test -tags upgrade_integration -c -o "$build/verify" ./internal/httpapi
if [ "${WITH_CLICKHOUSE:-0}" = 1 ]; then
  go test -c -o "$build/schema" ./internal/analytics/clickhouse
fi
chmod 755 "$build"

MYSQL_PASSWORD=$(openssl rand -hex 16)
export MYSQL_PASSWORD
container=$(docker run -d --network none "$@" \
  -e MYSQL_RANDOM_ROOT_PASSWORD=yes -e MYSQL_USER=fixture -e MYSQL_PASSWORD \
  -e MYSQL_DATABASE=fixture "$image")
if [ "${WITH_SUSTAINED:-0}" = 1 ]; then
  mode=$(docker inspect --format '{{.HostConfig.NetworkMode}} {{range .Mounts}}{{if eq .Destination "/var/lib/mysql"}}{{.Type}}{{end}}{{end}}' "$container")
  [ "$mode" = 'none volume' ] || { echo 'Expected network isolation and a disposable MySQL volume.' >&2; exit 1; }
fi
docker cp "$build" "$container:/fixture"
export HONEYPOT_TEST_CLICKHOUSE_DSN=
if [ "${WITH_CLICKHOUSE:-0}" = 1 ]; then
  pin=$(sed -n 's/.*:-\(clickhouse\/clickhouse-server:[^}]*\)}.*/\1/p' deploy/clickhouse/compose.yaml)
  app_password=$(openssl rand -hex 16)
  app_hash=$(printf %s "$app_password" | openssl dgst -sha256 -r | cut -d ' ' -f 1)
  analytics=$(docker run -d --network "container:$container" --tmpfs /var/lib/clickhouse \
    --tmpfs /var/log/clickhouse-server -e CLICKHOUSE_USER=honeynet_migrate \
    -e CLICKHOUSE_PASSWORD="$(openssl rand -hex 16)" -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
    -e HONEYPOT_CLICKHOUSE_APP_PASSWORD_SHA256="$app_hash" \
    -e HONEYPOT_CLICKHOUSE_INGEST_PASSWORD_SHA256="$(openssl rand -hex 32)" \
    -e HONEYPOT_CLICKHOUSE_QUERY_PASSWORD_SHA256="$(openssl rand -hex 32)" "$pin")
  docker cp migrations/clickhouse "$analytics:/migrations"
  docker cp deploy/clickhouse/init/bootstrap.sh "$analytics:/bootstrap.sh"
  docker exec -e HONEYPOT_CLICKHOUSE_MIGRATIONS_DIR=/migrations "$analytics" bash -ec '
    for i in {1..60}; do
      if clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" \
          --query "CREATE DATABASE IF NOT EXISTS honeynet_analytics" 2>/dev/null; then
        exec bash /bootstrap.sh
      fi
      sleep 1
    done
    echo "ClickHouse did not start" >&2
    exit 1'
  HONEYPOT_TEST_CLICKHOUSE_DSN="clickhouse://honeynet_app:$app_password@127.0.0.1:9000/honeynet_analytics"
  docker exec --user 65534:65534 -e HONEYPOT_TEST_CLICKHOUSE_DSN "$container" \
    /fixture/schema -test.run '^TestValidateSchemaIntegration$' -test.timeout 30s -test.v
fi
docker exec --user 65534:65534 -e MYSQL_PASSWORD -e HONEYPOT_TEST_CLICKHOUSE_DSN -e WITH_SUSTAINED "$container" \
  /fixture/verify -test.run "${UPGRADE_TEST_RUN:-^Test(LinuxAgentUpgrade|InteractionBackends)$}" -test.parallel=3 -test.timeout 5m -test.v
