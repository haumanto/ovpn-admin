# v0.6.1: the security floor under v0.6.0

This release changes no feature and no behaviour. It moves two things that v0.6.0's security scan found vulnerable, and nothing else.

## What was wrong

The scan on `v0.6.0` failed. It found two reachable vulnerabilities in `golang.org/x/net v0.62.0`, both reached from `helpers.go:178`:

- `GO-2026-7052`, excessive CPU in `httputil` reverse-proxy trailer handling.
- `GO-2026-7051`, excessive CPU in IDNA domain-name processing.

With that module bumped, the same scan found five more in the Go standard library, all reached through `net/http` and `mime/multipart`:

- `GO-2026-7052`, `GO-2026-7051`, `GO-2026-7049`, `GO-2026-7037`, `GO-2026-7039`.

## What changed

- `golang.org/x/net` `v0.62.0` to `v0.64.0`, with the transitive moves that tidy requires: `x/sys` `v0.50.0`, `x/term` `v0.48.0`, `x/text` `v0.44.0`.
- The Go toolchain to `1.26.12`, in `go.mod` and everywhere the build reads it, because the five standard-library fixes are in that runtime.

## The proof

- `govulncheck` in the workflow's own shape: exit 3 before, exit 0 and "No vulnerabilities found" after. Run twice, once by the card and once by me on the final commit.
- Go suite: 1280 pass, 0 fail, 33 skip, identical skips before and after.
- Both images build; Trivy on the fresh builds reports 0 critical and 0 high; the seccomp check passes.

## Upgrading

- From `v0.6.0`: pull the new images. No config change, no data change, no ceremony step.
- From `v0.5.x`: the `v0.6.0` instructions apply unchanged. Read `RELEASE-v0.6.0.md` and `UPGRADING.md` first.
