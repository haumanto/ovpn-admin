package main

// The QR code of the enrollment (SPEC D14, DECIDED O7, reversed by the owner on 2026-12-01).
//
// The picture is made HERE, on the server, from the same otpauth:// string that is shown as text and as a tap-to-open
// link, by the vendored encoder third_party/qr (rsc.io/qr v0.2.0, see its README; go.mod and go.sum do not change). It
// travels in the JSON answer of enroll/begin as a data: URL, so the login page, which is served without a session and
// has no static assets, can show it without a second request, a CDN or a library. The text and the link stay beside
// it: a QR code that is the only copy of the secret is a support call.
//
// The string holds the secret, so nothing here logs it, stores it or caches it; the answer that carries it is
// no-store (writeSessionJSON).

import (
	"encoding/base64"

	"ovpn-admin/third_party/qr"
)

// totpQRDataURL draws text as a QR code at error correction level M and returns it as a PNG data: URL.
func totpQRDataURL(text string) (string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()), nil
}
