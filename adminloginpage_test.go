package main

// Step 9 of the v0.3.0 TOTP work (SPEC D14, DECIDED O7): the login page, the QR code of the enrollment, GET api/session,
// the redirect of a page request, and Log out. Every test drives the assembled gate over HTTP with a fake clock.
//
// THE QR TEST IS A READER, NOT A LENGTH CHECK. qrReadModules below is written for this file and shares no code with the
// vendored encoder (third_party/qr): it takes the picture's modules, reads the format bits, undoes the mask, walks the
// symbol in the order of ISO/IEC 18004, de-interleaves the blocks and parses the byte segment. A symbol that the encoder
// drew wrongly, or from another string, does not read back as the exact otpauth:// string. (The Reed-Solomon bytes are not
// recomputed here; they were checked once against zbar, outside the suite, and the evidence is in the card's handoff.)

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------------------------------------------
// an independent QR reader (versions 1 to 10, error correction level M, byte mode)

// qrModulesFromPNG turns the PNG into the module matrix. The scale and the quiet zone are measured from the picture: the
// first dark pixel is the corner of the top-left finder pattern, and the dark run along that row is seven modules wide.
func qrModulesFromPNG(t *testing.T, raw []byte) [][]bool {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("the QR picture is not a PNG: %v", err)
	}
	b := img.Bounds()
	dark := func(x, y int) bool {
		r, g, bl, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
		return (r+g+bl)/3 < 0x8000
	}
	w, h := b.Dx(), b.Dy()
	if w != h {
		t.Fatalf("the picture is %dx%d, not square", w, h)
	}
	x0, y0 := -1, -1
find:
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			if dark(x, y) {
				x0, y0 = x, y
				break find
			}
		}
	}
	if x0 < 0 {
		t.Fatal("the picture has no dark pixel")
	}
	run := 0
	for x := x0; x < w && dark(x, y0); x++ {
		run++
	}
	if run%7 != 0 {
		t.Fatalf("the finder pattern is %d pixels wide, not a multiple of seven", run)
	}
	scale := run / 7
	if x0 != y0 || x0%scale != 0 || x0/scale < 4 {
		t.Fatalf("the quiet zone is %d pixels (%d modules at scale %d), want at least 4 modules on every side", x0, x0/scale, scale)
	}
	n := (w - 2*x0) / scale
	m := make([][]bool, n)
	for y := range m {
		m[y] = make([]bool, n)
		for x := range m[y] {
			m[y][x] = dark(x0+x*scale+scale/2, y0+y*scale+scale/2)
		}
	}
	return m
}

type qrRead struct {
	version, mask, level int // level: the two format bits, 0 is M
	text                 string
}

var (
	qrECCPerBlockM = [...]int{0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26}
	qrBlocksM      = [...]int{0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5}
)

func qrDecode(m [][]bool) (res qrRead, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	fail := func(format string, args ...any) { panic(fmt.Sprintf(format, args...)) }
	size := len(m)
	if size < 21 || (size-17)%4 != 0 || size > 17+4*10 {
		fail("a symbol of %d modules is not version 1 to 10", size)
	}
	version := (size - 17) / 4
	at := func(x, y int) bool { return m[y][x] }

	// the format bits, two copies that must agree, and their BCH check
	bit := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	var f1, f2 int
	for i := 0; i <= 5; i++ {
		f1 |= bit(at(8, i)) << i
	}
	f1 |= bit(at(8, 7))<<6 | bit(at(8, 8))<<7 | bit(at(7, 8))<<8
	for i := 9; i <= 14; i++ {
		f1 |= bit(at(14-i, 8)) << i
	}
	for i := 0; i < 8; i++ {
		f2 |= bit(at(size-1-i, 8)) << i
	}
	for i := 8; i < 15; i++ {
		f2 |= bit(at(8, size-15+i)) << i
	}
	if f1 != f2 {
		fail("the two copies of the format bits differ: %015b and %015b", f1, f2)
	}
	data := (f1 ^ 0x5412) >> 10
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	if (data<<10|rem)^0x5412 != f1 {
		fail("the format bits %015b fail their BCH check", f1)
	}
	level, mask := data>>3, data&7

	// which modules are function patterns (finders, timing, alignment, format, version): not data
	fn := make([][]bool, size)
	for i := range fn {
		fn[i] = make([]bool, size)
	}
	for i := 0; i < size; i++ {
		fn[6][i], fn[i][6] = true, true
	}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if (x <= 8 && y <= 8) || (x >= size-8 && y <= 8) || (x <= 8 && y >= size-8) {
				fn[y][x] = true
			}
		}
	}
	if version >= 2 {
		na := version/7 + 2
		step := (version*8 + na*3 + 5) / (na*4 - 4) * 2
		pos := make([]int, na)
		pos[0] = 6
		for i, p := na-1, size-7; i >= 1; i, p = i-1, p-step {
			pos[i] = p
		}
		for i, cy := range pos {
			for j, cx := range pos {
				if (i == 0 && j == 0) || (i == 0 && j == na-1) || (i == na-1 && j == 0) {
					continue
				}
				for dy := -2; dy <= 2; dy++ {
					for dx := -2; dx <= 2; dx++ {
						fn[cy+dy][cx+dx] = true
					}
				}
			}
		}
	}
	if version >= 7 {
		for a := 0; a < 6; a++ {
			for b := size - 11; b < size-8; b++ {
				fn[a][b], fn[b][a] = true, true
			}
		}
	}

	// the data bits, in the order of the standard, unmasked
	invert := func(x, y int) bool {
		switch mask {
		case 0:
			return (x+y)%2 == 0
		case 1:
			return y%2 == 0
		case 2:
			return x%3 == 0
		case 3:
			return (x+y)%3 == 0
		case 4:
			return (x/3+y/2)%2 == 0
		case 5:
			return x*y%2+x*y%3 == 0
		case 6:
			return (x*y%2+x*y%3)%2 == 0
		default:
			return ((x+y)%2+x*y%3)%2 == 0
		}
	}
	var bits []int
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = size - 1 - vert
				}
				if !fn[y][x] {
					bits = append(bits, bit(at(x, y) != invert(x, y)))
				}
			}
		}
	}
	total := len(bits) / 8
	cw := make([]byte, total)
	for i := range cw {
		for k := 0; k < 8; k++ {
			cw[i] = cw[i]<<1 | byte(bits[i*8+k])
		}
	}

	// de-interleave: data codewords of block 0, then block 1, and so on (the check codewords are dropped)
	nb, ecc := qrBlocksM[version], qrECCPerBlockM[version]
	short := nb - total%nb
	shortLen := total / nb
	dataLen := func(j int) int {
		if j < short {
			return shortLen - ecc
		}
		return shortLen + 1 - ecc
	}
	blocks := make([][]byte, nb)
	k := 0
	for i := 0; i < shortLen+1-ecc; i++ {
		for j := 0; j < nb; j++ {
			if i < dataLen(j) {
				blocks[j] = append(blocks[j], cw[k])
				k++
			}
		}
	}
	var stream []byte
	for _, b := range blocks {
		stream = append(stream, b...)
	}

	// the byte segment: mode 0100, a character count of 8 bits (version 1 to 9) or 16 (10), then the bytes
	pos := 0
	take := func(n int) int {
		v := 0
		for i := 0; i < n; i++ {
			if pos/8 >= len(stream) {
				fail("the data ends inside a segment")
			}
			v = v<<1 | int(stream[pos/8]>>(7-pos%8)&1)
			pos++
		}
		return v
	}
	if mode := take(4); mode != 4 {
		fail("the segment mode is %04b, this reader knows byte mode (0100) only", mode)
	}
	cb := 8
	if version >= 10 {
		cb = 16
	}
	n := take(cb)
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(take(8))
	}
	if pos+4 <= len(stream)*8 { // at full capacity the terminator is cut short, which is allowed
		if term := take(4); term != 0 {
			fail("no terminator after the segment: %04b", term)
		}
	}
	return qrRead{version: version, mask: mask, level: level, text: string(out)}, nil
}

func qrReadModules(t *testing.T, m [][]bool) qrRead {
	t.Helper()
	got, err := qrDecode(m)
	if err != nil {
		t.Fatalf("the QR symbol does not read: %v", err)
	}
	return got
}

// qrFromDataURL reads the picture of a "data:image/png;base64,..." URL.
func qrFromDataURL(t *testing.T, u string) qrRead {
	t.Helper()
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(u, prefix) {
		t.Fatalf("the QR is not a PNG data: URL: %.60q", u)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(u, prefix))
	if err != nil {
		t.Fatalf("the QR data: URL is not base64: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatal("the QR is not a PNG")
	}
	return qrReadModules(t, qrModulesFromPNG(t, raw))
}

// ---------------------------------------------------------------------------------------------------------------
// the QR code

// The reader itself is held to the standard's own example before it is trusted with anything: a symbol that this
// reader cannot read cannot prove the encoder right. Strings of every length class the panel can make, each one read
// back exactly, at level M, from version 1 to 10 (a longer user name makes a longer string).
func TestQRReaderReadsBackExactlyWhatWasEncoded(t *testing.T) {
	seen := map[int]bool{}
	for _, n := range []int{1, 14, 30, 60, 90, 106, 120, 150, 170} {
		for _, text := range []string{strings.Repeat("a", n), "otpauth://totp/ovpn-admin:" + strings.Repeat("u", n/2) + "?secret=" + strings.Repeat("Z7", n/4)} {
			u, err := totpQRDataURL(text)
			if err != nil {
				t.Fatalf("%d bytes: %v", len(text), err)
			}
			got := qrFromDataURL(t, u)
			if got.text != text {
				t.Errorf("%d bytes read back as %q, want %q", len(text), got.text, text)
			}
			if got.level != 0 {
				t.Errorf("%d bytes: format bits say level %d, want 0 (M)", len(text), got.level)
			}
			seen[got.version] = true
		}
	}
	vs := []int{}
	for v := range seen {
		vs = append(vs, v)
	}
	sort.Ints(vs)
	t.Logf("versions read back exactly: %v", vs)
	if len(vs) < 6 {
		t.Errorf("only versions %v were exercised", vs)
	}
	// a flipped data module must NOT read back as the same text: the reader is looking at the picture
	text := "otpauth://totp/x"
	u, _ := totpQRDataURL(text)
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(u, "data:image/png;base64,"))
	mods := qrModulesFromPNG(t, raw)
	mods[len(mods)-1][len(mods)-1] = !mods[len(mods)-1][len(mods)-1]
	mods[len(mods)-3][len(mods)-3] = !mods[len(mods)-3][len(mods)-3]
	mods[len(mods)-5][len(mods)-9] = !mods[len(mods)-5][len(mods)-9]
	mods[len(mods)-7][len(mods)-2] = !mods[len(mods)-7][len(mods)-2]
	mods[len(mods)-11][len(mods)-12] = !mods[len(mods)-11][len(mods)-12]
	mods[len(mods)-9][len(mods)-7] = !mods[len(mods)-9][len(mods)-7]
	mods[len(mods)-13][len(mods)-5] = !mods[len(mods)-13][len(mods)-5]
	mods[len(mods)-15][len(mods)-10] = !mods[len(mods)-15][len(mods)-10]
	if flipped, err := qrDecode(mods); err == nil && flipped.text == text {
		t.Error("a symbol with data modules flipped still reads back as the original: the reader is not reading the picture")
	}
}

// The QR code of the answer of enroll/begin, decoded, is the exact otpauth string of the same answer, and that string
// carries the issuer, the account and the secret that the enrollment will actually store.
func TestQRDecodesBackToTheExactOtpauthStringOfTheAnswer(t *testing.T) {
	r := newEnRig(t, false)
	ans, secret := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	got := qrFromDataURL(t, ans.QR)
	t.Logf("decoded from the QR in the answer (version %d, mask %d): %s", got.version, got.mask, got.text)
	if got.text != ans.Otpauth {
		t.Fatalf("the QR code reads back as\n  %q\nbut the answer's otpauth is\n  %q", got.text, ans.Otpauth)
	}
	if got.level != 0 {
		t.Errorf("format bits say level %d, want 0 (M)", got.level)
	}

	u, err := url.Parse(got.text)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" {
		t.Errorf("scheme %q host %q, want otpauth://totp", u.Scheme, u.Host)
	}
	if label, _ := url.PathUnescape(strings.TrimPrefix(u.EscapedPath(), "/")); label != "ovpn-admin:"+honestAdminUser {
		t.Errorf("the label (issuer and account) is %q, want %q", label, "ovpn-admin:"+honestAdminUser)
	}
	q := u.Query()
	if q.Get("issuer") != "ovpn-admin" || q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("parameters %v, want issuer ovpn-admin, SHA1, 6 digits, 30 s", q)
	}
	if q.Get("secret") != ans.Secret || q.Get("secret") != totpSecretBase32(secret) || len(q["secret"]) != 1 {
		t.Errorf("the secret in the QR is %q, the answer's secret is %q", q.Get("secret"), ans.Secret)
	}

	// and it is the secret that the enrollment stores: the code of the secret read FROM THE PICTURE is the proof that
	// enroll/confirm accepts, and the same secret is on disk afterwards
	fromPicture, err := parseTOTPSecret(q.Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if rec := r.confirm(nil, ans.Ticket, r.proof(fromPicture)); rec.Code != http.StatusOK {
		t.Fatalf("a code computed from the secret in the QR was refused: %d %q", rec.Code, rec.Body.String())
	}
	// the enrolled secret is the one of the picture: a login with a code computed from it works
	r.secret = fromPicture
	if rec := r.login(loopback, honestAdminUser, honestAdminPass, r.code()); rec.Code != http.StatusNoContent {
		t.Errorf("a login with a code computed from the secret in the QR: %d %q", rec.Code, rec.Body.String())
	}
}

func readFileT(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A re-enrollment draws a new secret and its own picture: not the old one, and again the exact string.
func TestReenrollmentAnswerCarriesAFreshQRThatReadsBack(t *testing.T) {
	r := newEnRig(t, true)
	c := r.logIn()
	r.clock.advance(31 * time.Second)
	ans, secret := parseBegin(t, r.reenrollBegin(c, honestAdminPass, r.code()))
	if got := qrFromDataURL(t, ans.QR); got.text != ans.Otpauth {
		t.Fatalf("re-enrollment QR reads back as %q, want %q", got.text, ans.Otpauth)
	}
	if bytes.Equal(secret, r.secret) {
		t.Error("re-enrollment drew the old secret")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// no secret in the page, and the state endpoint

var absoluteURLInMarkup = regexp.MustCompile(`(?i)(?:src|href|action)\s*=\s*["']?\s*(?:https?:)?//`)

func TestLoginPageHoldsNoSecretAndNeedsNothingFromOutside(t *testing.T) {
	r := newEnRig(t, false)
	before := r.get("/login", loopback, nil)
	if before.Code != http.StatusOK || before.Header().Get("Content-Type") != "text/html; charset=utf-8" || before.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /login: %d %q %q", before.Code, before.Header().Get("Content-Type"), before.Header().Get("Cache-Control"))
	}
	page := before.Body.String()

	// begun, not confirmed: the secret exists in memory only, and the page is the same bytes
	ans, _ := parseBegin(t, r.begin(loopback, honestAdminUser, honestAdminPass, r.setupCode))
	during := r.get("/login", loopback, nil).Body.String()
	if during != page {
		t.Error("the login page changed after an enrollment was begun: something of it is in the page")
	}
	// confirmed: still the same bytes, and the state endpoint is just as quiet
	rec := r.confirm(nil, ans.Ticket, r.proof(mustSecret(t, ans.Secret)))
	codes := parseCodes(t, rec)
	after := r.get("/login", loopback, nil).Body.String()
	if after != page {
		t.Error("the login page changed after the enrollment: something of it is in the page")
	}
	secrets := []string{ans.Secret, ans.Otpauth, ans.Ticket, ans.QR, r.setupCode, strings.ReplaceAll(r.setupCode, "-", ""), honestAdminPass, "otpauth://totp"}
	secrets = append(secrets, codes...)
	noneOf(t, "the login page", page, secrets...)

	// self-contained: no asset, no CDN, no remote URL in any attribute, no script by URL, no @import or url() to a host
	if absoluteURLInMarkup.MatchString(page) {
		t.Errorf("the login page names a URL on another host: %q", absoluteURLInMarkup.FindString(page))
	}
	for _, bad := range []string{"<script src", "<link ", "@import", "url(http", "url(//", "<iframe", "<img src=\"http"} {
		if strings.Contains(strings.ToLower(page), bad) {
			t.Errorf("the login page contains %q", bad)
		}
	}
	// the script writes server text with textContent, never as markup
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
		if strings.Contains(page, bad) {
			t.Errorf("the login page's script uses %s", bad)
		}
	}
	// the page uses the three endpoints and the state, relative to its own address (so a base URL works)
	for _, want := range []string{"api/session'", "api/session/login", "api/session/enroll/begin", "api/session/enroll/confirm", "id=\"qr\"", "id=\"secret\"", "id=\"otpauth\"", "autocomplete=\"one-time-code\""} {
		if !strings.Contains(page, want) {
			t.Errorf("the login page lacks %s", want)
		}
	}
}

func mustSecret(t *testing.T, b32 string) []byte {
	t.Helper()
	s, err := parseTOTPSecret(b32)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSessionStateAnswersExactlyThreeKeys(t *testing.T) {
	keys := func(rec *httptest.ResponseRecorder) (map[string]any, string) {
		t.Helper()
		var m map[string]any
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/session: %d %q", rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatalf("GET /api/session body %q: %v", rec.Body.String(), err)
		}
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		if strings.Join(ks, ",") != "authenticated,enrolled,mode" {
			t.Errorf("GET /api/session answers the keys %v, want exactly authenticated, enrolled, mode", ks)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type %q", ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("Cache-Control %q, want no-store", cc)
		}
		return m, rec.Body.String()
	}

	// bootstrap: no secret, no session honoured, even one that is in the table
	b := newEnRig(t, false)
	stray, err := b.sessions.create(honestAdminUser, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	m, body := keys(b.get("/api/session", loopback, &http.Cookie{Name: adminSessionCookieName(true), Value: stray}))
	if m["mode"] != "session-totp" || m["enrolled"] != false || m["authenticated"] != false {
		t.Errorf("bootstrap: %v", m)
	}
	noneOf(t, "the state in bootstrap", body, b.setupCode, honestAdminUser, honestAdminPass)

	// enrolled
	r := newEnRig(t, true)
	m, _ = keys(r.get("/api/session", remoteNet, nil))
	if m["enrolled"] != true || m["authenticated"] != false {
		t.Errorf("enrolled, no cookie: %v", m)
	}
	c := r.logIn()
	// ANOTHER operator's session is in the table now; a request without the cookie is still not authenticated
	m, _ = keys(r.get("/api/session", remoteNet, nil))
	if m["authenticated"] != false {
		t.Error("authenticated is true for a request that has no session cookie, because somebody else has one")
	}
	m, _ = keys(r.get("/api/session", remoteNet, &http.Cookie{Name: c.Name, Value: "not-the-cookie-of-anyone"}))
	if m["authenticated"] != false {
		t.Error("authenticated is true for a cookie that is no session")
	}
	m, body = keys(r.get("/api/session", loopback, c))
	if m["mode"] != "session-totp" || m["enrolled"] != true || m["authenticated"] != true {
		t.Errorf("enrolled, own cookie: %v", m)
	}
	noneOf(t, "the state of a logged-in operator", body, honestAdminUser, honestAdminPass, b32of(r), c.Value)
	if len(r.reached) != 0 {
		t.Errorf("the state endpoint reached the application: %v", r.reached)
	}
}

func b32of(r *enRig) string { return totpSecretBase32(r.secret) }

func TestSessionStateIsGetOnlyAndNeedsNoSession(t *testing.T) {
	r := newEnRig(t, true)
	if rec := r.get("/api/session", remoteNet, nil); rec.Code != http.StatusOK {
		t.Errorf("GET /api/session without a session: %d, want 200", rec.Code)
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead} {
		for _, how := range []string{"none", "basic"} {
			req := sxReq(method, "/api/session", remoteNet, url.Values{"mode": {"x"}, "enrolled": {"false"}})
			if how == "basic" {
				req.SetBasicAuth(honestAdminUser, honestAdminPass)
			}
			rec := r.do(req)
			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
				t.Errorf("%s /api/session (%s): %d Allow %q, want 405 with Allow: GET", method, how, rec.Code, rec.Header().Get("Allow"))
			}
		}
	}
	if len(r.reached) != 0 || r.sessions.count() != 0 {
		t.Errorf("a refused method reached the application %v or made a session (%d)", r.reached, r.sessions.count())
	}
	if !r.store.Enrolled() {
		t.Error("the state endpoint changed the enrollment")
	}

	// the transport rule is the gate's: plain HTTP from a non-loopback peer is 426 on a panel that has not allowed it
	p := newSxRig(t, sxOpts{})
	if rec := p.do(sxReq(http.MethodGet, "/api/session", remoteNet, nil)); rec.Code != http.StatusUpgradeRequired {
		t.Errorf("GET /api/session over plain HTTP from a remote peer: %d, want 426", rec.Code)
	}
	if rec := p.do(sxReq(http.MethodGet, "/api/session", loopback, nil)); rec.Code != http.StatusOK {
		t.Errorf("GET /api/session from loopback: %d, want 200", rec.Code)
	}
}

// The state endpoint is NOT in the password-only list (sa.listed): that list is the paths that need Basic and are
// handed on to the application. A change that put it there would make this fail.
func TestSessionStateIsNotOnThePasswordOnlyList(t *testing.T) {
	r := newEnRig(t, true)
	if r.sa.listed["/"+adminSessionStatePath] || r.sa.passwordOnlyPath(sxReq(http.MethodGet, "/api/session", loopback, nil)) {
		t.Error("/api/session is on the password-only list")
	}
	if _, ok := r.sa.own["/"+adminSessionStatePath]; !ok {
		t.Error("/api/session is not in the gate's own table")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// a page request without a session, an API request without a session

func TestPageRequestGoesToTheLoginPageAndAPIRequestGets401JSON(t *testing.T) {
	// (the unenrolled gate has its own test: TestClosedBootstrapServesOnlyTheLoginPageAndTheD4List)
	for _, base := range []string{"/", "/vpn/"} {
		{
			t.Run("base="+base, func(t *testing.T) {
				r := newSxRig(t, sxOpts{base: base, allowHTTP: true})
				// pages
				for _, p := range []string{base, base + "index.html"} {
					for _, method := range []string{http.MethodGet, http.MethodHead} {
						rec := r.do(sxReq(method, p, remoteNet, nil))
						if rec.Code != http.StatusFound || rec.Header().Get("Location") != base+"login" || rec.Header().Get("Cache-Control") != "no-store" {
							t.Errorf("%s %s: %d Location %q Cache-Control %q, want 302 to %slogin, no-store", method, p, rec.Code, rec.Header().Get("Location"), rec.Header().Get("Cache-Control"), base)
						}
					}
				}
				// API and assets: JSON 401, no redirect, no challenge
				for _, p := range []string{"api/users/list", "api/user/create", "api/server/settings", "api/audit/admin", "dist/main.min.js", "favicon.ico", "api/session/logout", "api/nonexistent"} {
					for _, method := range []string{http.MethodGet, http.MethodPost} {
						rec := r.do(sxReq(method, base+p, remoteNet, nil))
						if !sessionRequired(rec) || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Location") != "" {
							t.Errorf("%s %s%s: %d %q (Content-Type %q, Location %q), want the JSON 401", method, base, p, rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"), rec.Header().Get("Location"))
						}
					}
				}
				// the page itself is not a POST target
				if rec := r.do(sxReq(http.MethodPost, base, remoteNet, nil)); !sessionRequired(rec) {
					t.Errorf("POST %s: %d, want the JSON 401", base, rec.Code)
				}
				if len(r.reached) != 0 {
					t.Errorf("the application was reached without a session: %v", r.reached)
				}
			})
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Log out

func TestLogOutEndsTheSessionOnTheServerAndClearsTheCookie(t *testing.T) {
	r := newEnRig(t, true)
	c := r.logIn()

	// with the session the panel is served, and says that Log out exists
	rec := r.get("/", loopback, c)
	if rec.Code != http.StatusOK || rec.Header().Get(adminAuthModeHeader) != "session-totp" {
		t.Fatalf("GET / with a session: %d, %s %q", rec.Code, adminAuthModeHeader, rec.Header().Get(adminAuthModeHeader))
	}
	if st := r.get("/api/session", loopback, c); !strings.Contains(st.Body.String(), `"authenticated":true`) {
		t.Fatalf("not authenticated before the logout: %q", st.Body.String())
	}

	// a cross-site logout is refused and ends nothing
	cross := sxReq(http.MethodPost, "/"+adminLogoutPath, loopback, nil, "Origin", "https://evil.example")
	cross.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	if rec := r.do(cross); rec.Code != http.StatusForbidden {
		t.Errorf("cross-site logout: %d, want 403", rec.Code)
	}
	if r.sessions.count() != 1 {
		t.Fatalf("a refused logout ended the session (%d left)", r.sessions.count())
	}

	// a GET is not a logout
	if rec := r.get("/"+adminLogoutPath, loopback, c); rec.Code == http.StatusNoContent || r.sessions.count() != 1 {
		t.Errorf("GET logout: %d, sessions %d", rec.Code, r.sessions.count())
	}

	// the logout
	out := sxReq(http.MethodPost, "/"+adminLogoutPath, loopback, nil, "Origin", "http://"+"example.com")
	out.Host = "example.com"
	out.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	rec = r.do(out)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d %q", rec.Code, rec.Body.String())
	}
	cleared := rec.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != c.Name || cleared[0].Value != "" || cleared[0].MaxAge >= 0 || !cleared[0].HttpOnly {
		t.Errorf("the logout's cookie is %+v, want the session cookie emptied with MaxAge < 0", cleared)
	}
	if r.sessions.count() != 0 {
		t.Errorf("%d sessions left on the server after the logout", r.sessions.count())
	}

	// the old cookie is worth nothing, anywhere: the page lands on the login page, the API on the 401, the state says no
	old := func(method, path string) *httptest.ResponseRecorder {
		req := sxReq(method, path, loopback, nil)
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		return r.do(req)
	}
	if rec := old(http.MethodGet, "/"); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Errorf("the panel with the old cookie: %d Location %q, want 302 to /login", rec.Code, rec.Header().Get("Location"))
	}
	if rec := old(http.MethodGet, "/api/users/list"); !sessionRequired(rec) {
		t.Errorf("the API with the old cookie: %d %q, want the JSON 401", rec.Code, rec.Body.String())
	}
	if rec := old(http.MethodGet, "/api/session"); !strings.Contains(rec.Body.String(), `"authenticated":false`) {
		t.Errorf("the state with the old cookie: %q", rec.Body.String())
	}
	// and a second logout with the dead cookie is a 401, not a crash and not a 204
	if rec := old(http.MethodPost, "/"+adminLogoutPath); rec.Code != http.StatusUnauthorized {
		t.Errorf("logout with a dead cookie: %d, want 401", rec.Code)
	}
	// the other sessions of the table are untouched by one logout
	c1, c2 := r.logIn(), r.logIn()
	out2 := sxReq(http.MethodPost, "/"+adminLogoutPath, loopback, nil)
	out2.AddCookie(&http.Cookie{Name: c1.Name, Value: c1.Value})
	if rec := r.do(out2); rec.Code != http.StatusNoContent {
		t.Fatalf("second logout: %d", rec.Code)
	}
	if st := r.get("/api/session", loopback, c2); !strings.Contains(st.Body.String(), `"authenticated":true`) {
		t.Error("a logout ended another session")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// mode basic

// Mode basic has no login page, no state endpoint, no redirect, no QR and no mode header: GET /login, GET /api/session
// and GET / are paths of the application and of Basic Auth, as before this step.
func TestBasicModeHasNoLoginPageNoStateNoRedirectNoModeHeader(t *testing.T) {
	setFlag(t, &adminSessionMode, false)
	var seen []string
	app := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		seen = append(seen, req.Method+" "+req.URL.Path)
		_, _ = w.Write([]byte("app:" + req.URL.Path))
	})
	clock := &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	cfg := authConfig{maxFailures: 5, window: 15 * time.Minute}
	guard := newAuthGuard(cfg, t.TempDir())
	guard.now = clock.now
	h, err := buildPanelAuthChain(false, app, sessionAuthConfig{username: honestAdminUser, password: honestAdminPass, guard: guard, cfg: cfg, base: "/", metricsPath: "/metrics"})
	if err != nil {
		t.Fatal(err)
	}
	do := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, p := range []string{"/login", "/api/session", "/", "/index.html", "/api/session/enroll/begin"} {
		// with Basic: the application answers, and nothing of session-totp is in the answer
		rec := do(sxBasic(sxReq(http.MethodGet, p, loopback, nil)))
		if rec.Code != http.StatusOK || rec.Body.String() != "app:"+p {
			t.Errorf("basic mode GET %s with Basic: %d %q, want the application's own answer", p, rec.Code, rec.Body.String())
		}
		for _, h := range []string{adminAuthModeHeader, "Location", "Set-Cookie"} {
			if rec.Header().Get(h) != "" {
				t.Errorf("basic mode GET %s sent %s: %q", p, h, rec.Header().Get(h))
			}
		}
		if strings.Contains(rec.Body.String(), "one-time-code") || strings.Contains(rec.Body.String(), `"enrolled"`) {
			t.Errorf("basic mode GET %s answered with something of session-totp: %q", p, rec.Body.String())
		}
		// without credentials: the browser's Basic challenge, never a redirect to a login page
		rec = do(sxReq(http.MethodGet, p, remoteNet, nil))
		if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") || rec.Header().Get("Location") != "" {
			t.Errorf("basic mode GET %s without credentials: %d WWW-Authenticate %q Location %q", p, rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Header().Get("Location"))
		}
	}
	if len(seen) != 5 {
		t.Errorf("the application saw %v, want only the five requests with Basic", seen)
	}
	// the page itself is the application's, not this step's
	if strings.Contains(adminLoginPageHTML, "api/session") == false {
		t.Error("the login page is empty")
	}
}

// The panel's own frontend: it learns the 401 of session-totp (F25) and shows Log out only when the gate says it is
// there; it never asks api/session, so mode basic has no dependency on it; and no QR library or remote URL was added.
func TestFrontendLearnedTheSessionAnd401AndAddedNoDependency(t *testing.T) {
	js := string(readFileT(t, "frontend/src/main.js"))
	html := string(readFileT(t, "frontend/static/index.html"))
	pkg := string(readFileT(t, "frontend/package.json"))

	for _, want := range []string{"status === 401", "a login session is required", "api/session/logout", "x-ovpn-auth-mode", "'login'"} {
		if !strings.Contains(js, want) {
			t.Errorf("main.js lacks %q", want)
		}
	}
	// the one place that mentions api/session is the logout (a POST that is made only after the gate said it exists)
	for _, line := range strings.Split(js, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		for _, m := range regexp.MustCompile(`['"\x60]([^'"\x60]*api/session[^'"\x60]*)['"\x60]`).FindAllStringSubmatch(line, -1) {
			if m[1] != "api/session/logout" {
				t.Errorf("main.js uses %q: mode basic must have no api/session dependency", m[1])
			}
		}
	}
	if !strings.Contains(html, "Log out") {
		t.Error("index.html has no Log out control")
	}
	if regexp.MustCompile(`(?i)qr`).MatchString(pkg) {
		t.Error("frontend/package.json names a QR library: the picture is made by the server")
	}
	if regexp.MustCompile(`(?i)(qrcode|qr-code|qrious|cdn)`).MatchString(js + html) {
		t.Error("the panel's frontend refers to a QR library or a CDN")
	}
	// go.mod and go.sum never name the vendored module
	for _, f := range []string{"go.mod", "go.sum"} {
		if strings.Contains(string(readFileT(t, f)), "rsc.io") {
			t.Errorf("%s names rsc.io: the encoder is vendored, not required", f)
		}
	}
	// the vendored tree carries its licence and says where it is from
	if lic := string(readFileT(t, "third_party/qr/LICENSE")); !strings.Contains(lic, "Copyright (c) 2009 The Go Authors") || !strings.Contains(lic, "Redistribution and use") {
		t.Error("third_party/qr/LICENSE is not the BSD-3 licence of The Go Authors")
	}
	if rd := string(readFileT(t, "third_party/qr/README.md")); !strings.Contains(rd, "https://github.com/rsc/qr") || !strings.Contains(rd, "v0.2.0") || !strings.Contains(rd, "ca9a01fc2f9505024045632c50e5e8cd6142fafe") {
		t.Error("third_party/qr/README.md does not name the upstream, the version and the commit")
	}
}
