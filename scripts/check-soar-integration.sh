#!/usr/bin/env bash
# Exercise the real dispatcher against its isolated, test-only HTTPS peer.
set -euo pipefail
if (( $# )); then
  echo "Usage: $0 (no endpoint or credentials)" >&2
  exit 2
fi
cd "$(dirname "$0")/.."
export GOWORK=off GOPROXY=off GONOPROXY=none GOFLAGS='' GIN_MODE=test
# go test returns success when a filter matches nothing. Require all checks.
go test -mod=readonly -count=1 -timeout=60s -v -run '^TestSOAR(Integration|ReceiverVector|ReceiverConflict)$' ./internal/httpapi |
  awk '
    /^--- PASS: TestSOARIntegration / { integration=1 }
    /^--- PASS: TestSOARReceiverVector / { vector=1 }
    /^--- PASS: TestSOARReceiverConflict / { conflict=1 }
    { sub(/^[[:space:]]+soar_integration_test.go:[0-9]+: /, ""); print }
    END { exit !(integration && vector && conflict) }
  '
