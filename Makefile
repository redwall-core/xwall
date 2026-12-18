# xwall — Red Wall zero-signature transport
# Production build orchestration. Requires Go 1.27.5+.
# On Windows, running `make` requires Git Bash / MSYS2 / WSL.
#
# NOTE (Windows developers): the race detector requires cgo. Install a gcc
# toolchain (e.g. MSYS2 ucrt64) and ensure gcc is on PATH, or run targets
# inside WSL/Linux. CGO_ENABLED is set explicitly where required.

BINARY      := xwall
MODULE      := github.com/redwall-core/xwall/v2
CMD         := ./cmd/xwall
BUILD_DIR   := bin
VERSION     := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT      := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE  := $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS     := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)
GOFLAGS     := -trimpath
GO          ?= go

# Cross-compilation matrix: three desktop/server OSes, amd64 + arm64.
PLATFORMS   := linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64

# Test selection shared by test/race targets.
TEST_PKGS   := ./internal/... ./cmd/... ./pkg/... ./tests

.PHONY: all build test race bench lint vulncheck cross clean tidy vet help

all: build

## build: compile the xwall binary for the host platform into bin/
build:
	@mkdir -p $(BUILD_DIR)
	$(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY)$(if $(findstring windows,$(shell $(GO) env GOOS)),.exe,) $(CMD)

## test: run the unit/integration test suite
test:
	$(GO) test -v $(TEST_PKGS)

## race: run the full suite under the race detector (requires cgo/gcc)
race:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

## bench: run steady-state benchmarks with allocation metrics
bench:
	$(GO) test -bench=. -benchmem -run '^$$' ./tests

## vet: static vet analysis
vet:
	$(GO) vet ./...

## lint: strict golangci-lint (govet errcheck staticcheck ineffassign gosec revive)
lint:
	@command -v golangci-lint >/dev/null 2>&1 || { echo "golangci-lint not installed; see https://golangci-lint.run/welcome/install/"; exit 1; }
	golangci-lint run ./...

## vulncheck: scan stdlib and dependencies for known CVEs
vulncheck:
	@command -v govulncheck >/dev/null 2>&1 || { echo "govulncheck not installed; run: go install golang.org/x/vuln/cmd/govulncheck@latest"; exit 1; }
	govulncheck ./...

## tidy: normalize go.mod/go.sum
tidy:
	$(GO) mod tidy

## cross: build release binaries for linux/windows/darwin (amd64+arm64) into bin/cross/
cross:
	@mkdir -p $(BUILD_DIR)/cross
	@for platform in $(PLATFORMS); do \
		GOOS=$${platform%/*}; GOARCH=$${platform#*/}; \
		out="$(BUILD_DIR)/cross/$(BINARY)-$$GOOS-$$GOARCH"; \
		if [ "$$GOOS" = "windows" ]; then out="$$out.exe"; fi; \
		echo "building $$out"; \
		CGO_ENABLED=0 GOOS=$$GOOS GOARCH=$$GOARCH $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o "$$out" $(CMD) || exit 1; \
	done

## clean: remove build artifacts
clean:
	rm -rf $(BUILD_DIR)

## help: list targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //'
