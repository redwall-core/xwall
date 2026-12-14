# Contributing to xwall

Thank you for your interest in contributing to **xwall v2.0.0**.

## Requirements

- **Go `1.27.5+`**
- `golangci-lint` (configured via `.golangci.yml`)
- `gcc` / C toolchain for `-race` testing (`CGO_ENABLED=1`)

## Engineering Standards

- **Minimal dependency footprint:** Only the three approved external modules (`github.com/refraction-networking/utls`, `golang.org/x/crypto`, `golang.org/x/net`) are permitted in `go.mod`. Everything else uses the Go standard library.
- **Zero-allocation hot paths:** `internal/wire`, `internal/crypto` (`SealEnvelope` / `OpenEnvelope`), and steady-state packet loops must preserve `0 B/op, 0 allocs/op`.
- **Lock hierarchy:** Always follow `ServerRegistry.mu -> Session.mu -> Stream.mu -> schedQueue.mu`. Never acquire another lock while holding leaf locks (`Session.retxMu`, `linkConn.rttMu`, `UDPFlow.rxMu`).
- **Line endings:** Strictly `LF` across all files.
- **OPSEC:** Never include real IPs, personal domains, private keys, PSKs, credentials, or local machine paths in code, tests, examples, or commit messages.

## Verification Checklist

Before opening a pull request, run:

```bash
gofmt -l .
go vet ./...
golangci-lint run ./...
CGO_ENABLED=1 go test -race -count=1 ./...
go test -run '^$' -bench='Benchmark(SealOpen|Frame|Envelope)' -benchtime=500ms -benchmem ./internal/crypto ./tests
```
