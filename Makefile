VERSION ?= 1.1.0
export GOTOOLCHAIN ?= go1.26.12
TARGET_OS ?= linux
TARGET_ARCH ?= amd64
export VERSION TARGET_OS TARGET_ARCH

.PHONY: dev-server dev-agent dev-web build build-server build-agent build-agent-guard agents release release-server release-server-only release-agent release-agents release-all test smoke-pot-control clickhouse-install clickhouse-migrate clickhouse-smoke clickhouse-uninstall
.PHONY: test-offsite test-soar test-backup test-capacity test-coverage test-scripts test-release test-windows test-windows-cross test-agent-cross test-linux-installer test-linux-upgrade quick-deploy

dev-server:
	go run ./cmd/server

dev-web:
	cd web && npm run dev

dev-agent:
	go run ./cmd/agent --config ./tmp/agent.json

build: build-server build-agent build-agent-guard

build-server:
	cd web && npm run build
	go build -trimpath -ldflags "-X main.version=$$VERSION" -o bin/honeynet-server ./cmd/server

build-agent:
	go build -trimpath -ldflags "-X main.version=$$VERSION" -o bin/honeynet-agent ./cmd/agent

build-agent-guard:
	go build -trimpath -ldflags "-X main.version=$$VERSION" -o bin/honeynet-agent-guard ./cmd/agent-guard

agents:
	./scripts/build-agent-downloads.sh "$$VERSION"

release: release-server

release-server:
	./scripts/build-release.sh "$$VERSION" "$$TARGET_OS" "$$TARGET_ARCH"

release-server-only:
	./scripts/build-release.sh "$$VERSION" "$$TARGET_OS" "$$TARGET_ARCH" server-only

release-agent:
	./scripts/build-agent-release.sh "$$VERSION" "$$TARGET_OS" "$$TARGET_ARCH"

release-agents:
	./scripts/build-all-agent-releases.sh "$$VERSION"

release-all: release-server release-agent

test: test-scripts
	go test ./...
	cd web && npm run lint

test-scripts:
	./scripts/test-network-addresses.sh
	python3 scripts/test-first-boot.py
	@set -e; for script in backup-honeynet verify-backup test-backup export-backup offsite-drill check-soar-integration; do bash -n "scripts/$$script.sh"; done
	bash -n scripts/check-migration.sh
	bash -n scripts/test-migration-rehearsal.sh
	@set -e; for script in build-release build-agent-downloads build-agent-release build-all-agent-releases \
		install-agent install-agent-darwin install-server one-click-deploy install-clickhouse migrate-clickhouse smoke-clickhouse uninstall-clickhouse; do \
		test -x "scripts/$$script.sh" || { echo "Missing executable scripts/$$script.sh"; exit 1; }; \
		sh -n "scripts/$$script.sh"; done
	@set -e; for script in scripts/lib/*.sh; do sh -n "$$script"; done
	@set -e; for script in scripts/smoke*.mjs; do node --check "$$script"; done

test-linux-installer:
	python3 scripts/test-linux-installer.py

test-release: test-scripts test-linux-installer
	python3 scripts/test-release.py

test-windows:
	pwsh -NoProfile -NonInteractive -File scripts/test-windows-installers.ps1

test-windows-cross:
	@set -e; for arch in amd64 386 arm64; do \
		pwsh -NoProfile -NonInteractive -File scripts/test-windows-runtime.ps1 -CompileOnly -Arch "$$arch"; done

test-agent-cross:
	@set -e; for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do \
		os=$${target%/*}; arch=$${target#*/}; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" go build -trimpath -o /dev/null ./cmd/agent; \
		if [ "$$os" != "windows" ]; then \
			CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" go build -trimpath -o /dev/null ./cmd/agent-guard; \
		fi; \
	done

test-backup:
	./scripts/test-backup.sh

test-offsite:
	python3 -I -B scripts/test-offsite.py

test-soar:
	./scripts/check-soar-integration.sh
	go test -race -count=1 -run '^TestHoneynetLoop$$' ./internal/httpapi

test-capacity:
	WITH_SUSTAINED=1 ./scripts/test-linux-upgrade.sh

test-coverage:
	python3 scripts/test-node-coverage.py

test-linux-upgrade:
	./scripts/test-linux-upgrade.sh

smoke-pot-control:
	node scripts/smoke-pot-control.mjs

quick-deploy:
	sudo ./scripts/one-click-deploy.sh $(ARGS)

clickhouse-install:
	sudo ./scripts/install-clickhouse.sh

clickhouse-migrate:
	sudo ./scripts/migrate-clickhouse.sh

clickhouse-smoke:
	sudo ./scripts/smoke-clickhouse.sh

clickhouse-uninstall:
	sudo ./scripts/uninstall-clickhouse.sh
