# qr (vendored)

QR code encoder. `ovpn-admin` uses it in mode `session-totp` to draw the enrollment `otpauth://` link as a QR code (`adminqr.go`, step 9 of the v0.3.0 TOTP work, SPEC D14, DECIDED O7). The code is made on the server and travels inside the JSON answer of `api/session/enroll/begin` as a `data:` URL, so nothing is fetched at runtime and no frontend library is involved.

| | |
|---|---|
| Upstream | https://github.com/rsc/qr (import path `rsc.io/qr`) |
| Version | v0.2.0 |
| Commit | `ca9a01fc2f9505024045632c50e5e8cd6142fafe` (tag `v0.2.0`, 2018-06-05) |
| Module hash | `h1:6vBLea5/NRMVTz8V66gipeLycZMl/+UlFmk8DvqQ6WY=` (what `go mod download rsc.io/qr@v0.2.0` reports) |
| License | BSD-3-Clause, "Copyright (c) 2009 The Go Authors", see [LICENSE](LICENSE) (unchanged copy of the upstream file) |
| Dependencies | none (standard library only) |

The module is **not** added to `go.mod` or `go.sum`: this tree is part of the `ovpn-admin` module and is imported as `ovpn-admin/third_party/qr`. If a `require rsc.io/qr` line ever seems necessary, something is wrong.

## What is vendored and what is changed

Vendored, byte for byte except for the import paths below: `qr.go`, `png.go`, `coding/qr.go`, `gf256/gf256.go`, `LICENSE`, and the upstream tests of `gf256` (`gf256_test.go`, `blog_test.go`; they need nothing but the standard library).

Not vendored: `coding/gen.go` (a generator behind `// +build ignore`), `coding/qr_test.go` and `libqrencode/` (the tests compare against the C library libqrencode through cgo; the package itself uses no C), `png_test.go` (it writes `x.png` into the source tree on every run; the PNG is decoded and read back by `adminloginpage_test.go` instead), the upstream `README.md` and `go.mod`.

**The only change to the Go source** is the import paths, because the packages now live inside the `ovpn-admin` module:

| File | Upstream | Here |
|---|---|---|
| `qr.go` | `package qr // import "rsc.io/qr"` and `import "rsc.io/qr/coding"` | `ovpn-admin/third_party/qr` and `ovpn-admin/third_party/qr/coding` |
| `coding/qr.go` | `package coding // import "rsc.io/qr/coding"` and `import "rsc.io/qr/gf256"` | `ovpn-admin/third_party/qr/coding` and `ovpn-admin/third_party/qr/gf256` |
| `gf256/gf256.go` | `package gf256 // import "rsc.io/qr/gf256"` | `ovpn-admin/third_party/qr/gf256` |

Check: `grep -rn "rsc.io" third_party/qr` finds nothing, and `diff` against a checkout of tag `v0.2.0` shows only those lines.

## API used here

`qr.Encode(text string, level qr.Level) (*qr.Code, error)` takes **two** arguments. `Code.PNG()` returns a PNG with 8 image pixels per module and a 4-module white border. The encoder always uses mask 0 (upstream "TODO: Pick appropriate mask"); every reader accepts that.

## Updating

Fetch the new tag, copy the same files, redo the three import-path edits, run `go test . ./third_party/qr/...` (the `TestQR*` tests of `adminloginpage_test.go` read the picture back with an independent reader), and update this table.
