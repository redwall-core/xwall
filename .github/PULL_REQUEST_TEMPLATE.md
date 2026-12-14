## Summary

<!-- Briefly describe what changed and why. Keep the description focused on user-visible and protocol-visible behavior. -->

## Linked issue

Fixes #

## Verification checklist

- [ ] `gofmt` has been run on all changed Go files.
- [ ] `go vet ./...` passes.
- [ ] `golangci-lint run ./...` passes with zero issues.
- [ ] `go test -race ./...` passes.
- [ ] `docs/PROTOCOL.md` and `docs/PROTOCOL.ru.md` were updated if behavior or configuration semantics changed.
- [ ] The envelope/frame hot path still benchmarks at `0 allocs/op` where applicable.
- [ ] This PR contains no secrets, credentials, personal infrastructure details, or real private/public IP addresses.
- [ ] I agree that this contribution is licensed under the MPL-2.0 license.

## Notes for reviewers

<!-- Optional: migration notes, compatibility concerns, benchmark results, or areas that need extra scrutiny. -->
