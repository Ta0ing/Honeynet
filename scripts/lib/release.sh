#!/bin/sh
# Shared by the release entry points. Keep targets in sync with the signed
# Agent builds supported by internal/httpapi/upgrades.go.
AGENT_TARGETS='linux/386 linux/amd64 linux/arm linux/arm64 linux/loong64 darwin/amd64 darwin/arm64 windows/386 windows/amd64 windows/arm64'
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
. "$SCRIPT_DIR/lib/go-version.sh"

require_command() {
  command -v "$1" >/dev/null 2>&1 || { echo "$1 is required to build this release." >&2; return 1; }
}

prepare_release() {
  # The signer only accepts these version strings. Reject path separators
  # before creating any directories or interpolating linker flags.
  case "$VERSION" in
    ''|[!0-9A-Za-z]*|*[!0-9A-Za-z._+-]*) echo "Invalid release version: $VERSION" >&2; return 2 ;;
  esac
  [ "${#VERSION}" -le 64 ] || { echo "Release versions cannot exceed 64 characters." >&2; return 2; }
  cd "$ROOT"
  export GOTOOLCHAIN=${GOTOOLCHAIN:-go1.26.12} COPYFILE_DISABLE=1
  honeynet_require_release_go
  require_command python3
  python3 -c 'import sys
if sys.version_info < (3, 8):
    sys.exit("Python 3.8 or newer is required for release packaging.")'
  LDFLAGS="-s -w -X main.version=$VERSION"
  OUTPUT=${1:-${HONEYPOT_RELEASE_DIR:-dist}}
  mkdir -p "$OUTPUT"
  OUTPUT=$(CDPATH= cd -- "$OUTPUT" && pwd)
  WORK=$(mktemp -d "$OUTPUT/.honeynet-build.XXXXXXXX")
  trap 'rm -rf "$WORK"' EXIT
  trap 'exit 1' HUP INT TERM
}

build_binary() {
  CGO_ENABLED=0 GOOS=$1 GOARCH=$2 GOARM=7 go build -mod=readonly -buildvcs=false \
    -trimpath -ldflags "$LDFLAGS" -o "$3" "./cmd/$4"
}

copy_templates() {
  python3 -I -B "$SCRIPT_DIR/lib/public-assets.py" templates "$1"
  cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.md" "$1/"
}

copy_release_docs() {
  python3 -I -B "$SCRIPT_DIR/lib/public-assets.py" screenshots "$1"
  cp "$ROOT/README.md" "$ROOT/SECURITY.md" "$ROOT/CHANGELOG.md" "$1/"
  for extra_doc in README.en.md README.zh-TW.md; do
    [ -f "$ROOT/$extra_doc" ] && cp "$ROOT/$extra_doc" "$1/"
  done
  cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.md" "$1/"
  cp "$ROOT/docs/guide.md" "$1/docs/"
  for zh_doc in 软件安装指南.md 用户手册.md 产品白皮书.md; do
    cp "$ROOT/docs/$zh_doc" "$1/docs/"
  done
  mkdir -p "$1/docs/reviews"
  for review in "$ROOT"/docs/reviews/*.md; do
    [ -f "$review" ] || continue
    [ "${review##*/}" = "2026-12-12-intel-readiness.md" ] && continue
    cp "$review" "$1/docs/reviews/"
  done
}

build_downloads() {
  mkdir -p "$1"
  for target in $AGENT_TARGETS; do
    os=${target%/*}
    arch=${target#*/}
    if [ "$os" = windows ]; then
      build_binary "$os" "$arch" "$1/honeynet-agent-$os-$arch.exe" agent
    else
      build_binary "$os" "$arch" "$1/honeynet-agent-$os-$arch" agent
      build_binary "$os" "$arch" "$1/honeynet-agent-guard-$os-$arch" agent-guard
    fi
  done
  python3 "$SCRIPT_DIR/lib/archive.py" "$2" "$1/honeypot-templates-server.tar.gz" "$1/honeypot-templates-server.zip"
}

publish_release() {
  python3 -I -B "$SCRIPT_DIR/lib/public-assets.py" docs "$WORK/$NAME" --version "$VERSION"
  printf '%s\n' "$VERSION" > "$WORK/$NAME/VERSION"
  python3 -I -B -c '
import hashlib, sys
from pathlib import Path
base = Path(sys.argv[1])
lines = []
for p in sorted(base.rglob("*")):
    if not p.is_file() or p.name in ("SHA256SUMS", ".DS_Store") or p.name.startswith("._"):
        continue
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    lines.append(f"{h.hexdigest()}  {p.relative_to(base).as_posix()}\n")
(base / "SHA256SUMS").write_text("".join(lines), encoding="utf-8", newline="\n")
' "$WORK/$NAME"
  case "$TARGET_OS" in
    windows) archive=$NAME.zip ;;
    linux|darwin) archive=$NAME.tar.gz ;;
  esac
  python3 "$SCRIPT_DIR/lib/archive.py" "$WORK" "$WORK/$archive" --package "$NAME"
  mv -f "$WORK/$archive" "$WORK/$archive.sha256" "$OUTPUT/"
  echo "$OUTPUT/$archive"
}
