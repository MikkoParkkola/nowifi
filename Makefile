VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//')
GO_VERSION := $(shell sed -n 's/^go //p' go.mod)
GO_RUN := GOTOOLCHAIN=go$(GO_VERSION) go
GO_TESTFLAGS ?=
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build clean docs test test-netns test-macos test-short test-coverage vet lint ci all release-archives darwin-arm64 darwin-amd64 linux-arm64 linux-amd64 macos-app

# Native build (CGO enabled on darwin → menubar included)
build:
	$(GO_RUN) build -ldflags "$(LDFLAGS)" -o bin/nowifi ./cmd/nowifi
	$(GO_RUN) build -ldflags "$(LDFLAGS)" -o bin/nowifi-helper ./cmd/nowifi-helper

# Native macOS app: one integrated binary, native menubar, embedded dashboard.
# This is an unsigned development bundle; release signing/notarization is a
# separate distribution step and must never change the runtime architecture.
macos-app: build
	rm -rf dist/Nowifi.app
	mkdir -p dist/Nowifi.app/Contents/MacOS dist/Nowifi.app/Contents/Resources
	cp bin/nowifi dist/Nowifi.app/Contents/MacOS/nowifi-core
	cp bin/nowifi-helper dist/Nowifi.app/Contents/MacOS/nowifi-helper
	cp packaging/macos/Info.plist dist/Nowifi.app/Contents/Info.plist
	printf '%s\n' '#!/bin/sh' 'exec "$$(dirname "$$0")/nowifi-core" menubar' > dist/Nowifi.app/Contents/MacOS/Nowifi
	chmod +x dist/Nowifi.app/Contents/MacOS/Nowifi
	@echo "Built dist/Nowifi.app (unsigned development bundle)"

# All cross-compile targets (CGO disabled → no menubar in cross-compiled binaries)
all: darwin-arm64 darwin-amd64 linux-arm64 linux-amd64

darwin-arm64:
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO_RUN) build -ldflags "$(LDFLAGS)" -o bin/nowifi-darwin-arm64 ./cmd/nowifi
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO_RUN) build -ldflags "$(LDFLAGS)" -o bin/nowifi-helper-darwin-arm64 ./cmd/nowifi-helper

darwin-amd64:
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO_RUN) build -ldflags "$(LDFLAGS)" -o bin/nowifi-darwin-amd64 ./cmd/nowifi
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO_RUN) build -ldflags "$(LDFLAGS)" -o bin/nowifi-helper-darwin-amd64 ./cmd/nowifi-helper

linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO_RUN) build -ldflags "$(LDFLAGS)" -o bin/nowifi-linux-arm64 ./cmd/nowifi

linux-amd64:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO_RUN) build -ldflags "$(LDFLAGS)" -o bin/nowifi-linux-amd64 ./cmd/nowifi

# Build all targets, package as tar.gz, generate sha256 checksums
release-archives: all
	cd bin && for f in nowifi-darwin-arm64 nowifi-darwin-amd64; do \
		COPYFILE_DISABLE=1 tar czf "$$f.tar.gz" "$$f" "$$(echo "$$f" | sed 's/^nowifi/nowifi-helper/')"; \
	done
	cd bin && for f in nowifi-linux-amd64 nowifi-linux-arm64; do \
		COPYFILE_DISABLE=1 tar czf "$$f.tar.gz" "$$f"; \
	done
	cd bin && shasum -a 256 *.tar.gz > checksums.sha256
	@echo "Release artifacts in bin/:"
	@ls -la bin/*.tar.gz bin/checksums.sha256

test:
	$(GO_RUN) test $(GO_TESTFLAGS) ./...

test-short:
	$(GO_RUN) test -short $(GO_TESTFLAGS) ./...

# Linux only: run full sessions in an isolated network namespace (needs sudo).
test-netns:
	mkdir -p bin
	$(GO_RUN) test -c -o bin/cli.test ./internal/cli
	sudo bin/cli.test -test.run '^TestSessionInNetworkNamespace$$' -test.v

# Packages with platform-specific behavior.
test-macos:
	$(GO_RUN) test -count=1 ./internal/platform ./internal/guard ./internal/cli ./internal/ui ./internal/detect ./internal/config ./internal/capture ./internal/failreport ./internal/toolchain

test-coverage:
	$(GO_RUN) test $(GO_TESTFLAGS) -coverprofile=coverage.out ./...
	$(GO_RUN) tool cover -func=coverage.out

vet:
	$(GO_RUN) vet ./...

lint: vet
	@if command -v staticcheck >/dev/null 2>&1; then \
		staticcheck ./...; \
	else \
		echo "staticcheck not installed, skipping"; \
	fi
	@if command -v govulncheck >/dev/null 2>&1; then \
		govulncheck ./...; \
	else \
		echo "govulncheck not installed, skipping"; \
	fi

# Regenerate docs/REFERENCE.md and the README technique table.
docs:
	UPDATE_DOCS=1 $(GO_RUN) test -count=1 -run 'TestReferenceDocIsCurrent|TestReadmeTechniqueTable' ./internal/cli

ci: build vet test

clean:
	rm -rf bin/
