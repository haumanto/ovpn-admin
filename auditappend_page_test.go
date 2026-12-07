package main

// Tests T15 and the static half of T17 of the audit-append design: the three sentences of the page, and the place, the markup and
// the text of the banner on the users view. They read the tracked source of the page (frontend/static/index.html,
// frontend/src/main.js, frontend/src/auditbanner.js) as adminloginpage_test.go reads the login page. The page's texts and its
// loader are also tested without a browser in frontend/src/auditbanner.test.mjs (node --test).

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

func auditPageFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func auditSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ---- T15: the three sentences ------------------------------------------------------------------------------------------------------

func TestAuditT15_TheThreeSentencesNameNoSingleCauseAndSayNoMoreThanMay(t *testing.T) {
	html := auditPageFile(t, "frontend/static/index.html")
	tooltip := "No connection found in the audit log. Logins before v0.1.1 are not recorded. While the banner above the list reports a fault, new logins may be missing too."
	history := "Logins are recorded from v0.1.1 on. While the banner on the users view reports a fault, new logins may be missing."
	if n := strings.Count(html, "'"+tooltip+"'"); n != 2 {
		t.Errorf("the tooltip stands %d times, want 2 (the card and the table cell)", n)
	}
	if n := strings.Count(html, ">"+history+"</span>"); n != 1 {
		t.Errorf("the sentence of the empty history stands %d times, want 1", n)
	}
	// no sentence of the old wording is left
	for _, old := range []string{"'No connection found in the audit log. Logins before v0.1.1 are not recorded.'", "Earlier logins are not available."} {
		if strings.Contains(html, old) {
			t.Errorf("the page still holds the old sentence %q", old)
		}
	}
	for name, s := range map[string]string{"the tooltip": tooltip, "the empty history": history} {
		// the one statement that is true of the past, "before v0.1.1", is the only place that says "not recorded"
		rest := strings.ReplaceAll(s, "Logins before v0.1.1 are not recorded.", "")
		for _, bad := range []string{"not recorded", "are lost", "is lost", "cannot", "will ", "only ", "because", "since the"} {
			if strings.Contains(rest, bad) {
				t.Errorf("%s: %q says %q: it must not name one cause or say more than \"may\"", name, s, bad)
			}
		}
		if !strings.Contains(s, "may be missing") {
			t.Errorf("%s does not say \"may\"", name)
		}
		if !strings.Contains(s, "While the banner") {
			t.Errorf("%s does not point to the banner", name)
		}
	}
	// where the sentences stand: the history sentence in the history dialog, the tooltip on "Last login"
	if !strings.Contains(html, "No login events recorded for {{ dialog.username }}.") {
		t.Errorf("the heading of the empty history is gone")
	}
}

// ---- T17: the banner on the users view ----------------------------------------------------------------------------------------------

// auditUsersView is the text of the users view in index.html: from its section to the toolbar.
func auditUsersView(t *testing.T) string {
	t.Helper()
	html := auditPageFile(t, "frontend/static/index.html")
	i := strings.Index(html, "<section v-show=\"view == 'users'\"")
	if i < 0 {
		t.Fatal("the users view is gone")
	}
	return html[i:]
}

func TestAuditT17_TheBannerIsTheFirstThingInTheUsersViewBeforeThePoolBannerAndTheHashBlock(t *testing.T) {
	view := auditUsersView(t)
	idx := func(s string) int {
		i := strings.Index(view, s)
		if i < 0 {
			t.Fatalf("%q is not in the users view", s)
		}
		return i
	}
	h1 := idx(`<h1 id="users-h"`)
	errLine := idx(`id="audit-append-error"`)
	bar := idx(`id="audit-append-bar"`)
	pool := idx(`id="pool-conflict-bar"`)
	hash := idx(`id="hash-cost-block"`)
	cert := idx(`id="server-cert-card"`)
	if !(h1 < errLine && errLine < bar && bar < pool && pool < hash && hash < cert) {
		t.Errorf("order in the users view: h1 %d, audit-append-error %d, audit-append-bar %d, pool-conflict-bar %d, hash-cost-block %d, certificate card %d", h1, errLine, bar, pool, hash, cert)
	}
	// nothing but a comment and the two elements stands between the heading and the pool banner
	between := view[h1:pool]
	between = regexp.MustCompile(`(?s)<!--.*?-->`).ReplaceAllString(between, "")
	for _, tag := range regexp.MustCompile(`<([a-z0-9]+)`).FindAllStringSubmatch(between, -1) {
		switch tag[1] {
		case "h1", "p", "div", "svg", "use", "strong":
		default:
			t.Errorf("the element <%s> stands between the heading and the pool banner", tag[1])
		}
	}
}

func TestAuditT17_TheBannerElementsHaveNoButtonRoleStatusAndBindTheirTextAsText(t *testing.T) {
	view := auditUsersView(t)
	start := strings.Index(view, `<p class="ov-small ov-muted" id="audit-append-error"`)
	end := strings.Index(view, "<!-- D4 (RANGE-SPLIT.md 4.3)")
	if start < 0 || end < start {
		t.Fatal("the two elements are not where the test expects them")
	}
	mine := view[start:end]
	for _, want := range []string{
		`id="audit-append-error" role="status" v-if="auditAppendErrorText">{{ auditAppendErrorText }}</p>`,
		`id="audit-append-bar" role="status" v-if="auditBanner">`,
		`<strong>{{ auditBanner.strong }}</strong>{{ auditBanner.rest }}`,
		`'ov-banner-error' : 'ov-banner-warn'`,
	} {
		if !strings.Contains(mine, want) {
			t.Errorf("the elements do not hold %q", want)
		}
	}
	for _, bad := range []string{"<button", "v-html", "dismiss", "@click", "localStorage", "setInterval", "<a "} {
		if strings.Contains(mine, bad) {
			t.Errorf("the banner holds %q: no button, no markup bound as text, nothing stored, no link (<a>)", bad)
		}
	}
	if n := strings.Count(mine, `role="status"`); n != 2 {
		t.Errorf("%d elements with role=status, want 2", n)
	}
}

func TestAuditT17_TheTextsAreInTheBuilderModuleWordForWordAndNotInThePage(t *testing.T) {
	js := auditPageFile(t, "frontend/src/auditbanner.js")
	for _, want := range []string{
		"'The connection hooks could not append to their event file when tested ' + age + ' ago'",
		"' (' + reason + '). While that lasts, new logins are not recorded: last login and login history may be empty or out of date. Fix: ' + fix + '.'",
		"'It is not proven that connection events are being recorded: the write test did not pass ' + age + ' ago'",
		"' (' + reason + '). Last login and login history may be out of date. Fix: ' + fix + '.'",
		"'It is not proven that connection events are being recorded:'",
		"' ' + reason + '. Last login and login history may be out of date. Fix: ' + fix + '.'",
		"'Could not check whether connection events are being recorded'",
		"' (' + error + '). Last login and login history may be out of date.'",
		"'Could not check again whether connection events are being recorded (' + error + '). What this banner says about that is from an earlier check.'",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("auditbanner.js does not hold %q", want)
		}
	}
	html := auditPageFile(t, "frontend/static/index.html")
	for _, s := range []string{"connection events are being recorded", "could not append to their event file"} {
		if strings.Contains(html, s) {
			t.Errorf("index.html holds the banner text %q: the texts live in the builder module", s)
		}
	}
}

func TestAuditT17_TheLoaderIsCalledAtTheMountAndFromTheUserListLoadAndTheHashBlockIsAsItWas(t *testing.T) {
	mainJS := auditPageFile(t, "frontend/src/main.js")
	if n := strings.Count(mainJS, "\n    this.loadAuditAppend();\n"); n != 1 {
		t.Errorf("mounted calls the loader %d times, want 1", n)
	}
	if n := strings.Count(mainJS, "_this.loadAuditAppend();"); n != 1 {
		t.Errorf("the user-list load calls the loader %d times, want 1", n)
	}
	if strings.Contains(mainJS, "api/selftest") {
		t.Errorf("the page calls api/selftest")
	}
	if loader := mainJS[strings.Index(mainJS, "loadAuditAppend: function"):strings.Index(mainJS, "loadHashCost: function")]; strings.Contains(loader, "setInterval") || strings.Contains(loader, "setTimeout") {
		t.Errorf("the loader has a timer")
	}

	// the password-hash block of the page and its loader are byte for byte as at the base (9e74289)
	html := auditPageFile(t, "frontend/static/index.html")
	hs := strings.Index(html, "      <!-- Password hash status (SPEC rehash-severity 4)")
	he := strings.Index(html, "      <!-- server certificate: days left from GET api/certs/expiry -->")
	if hs < 0 || he < hs {
		t.Fatal("the password-hash block is not where it was")
	}
	if got, want := auditSHA(html[hs:he]), "2f4715c5b05a7cc65dbd4eae6c2237c7e58e30838da9664025071b8577e57b00"; got != want {
		t.Errorf("hash-cost-block (index.html, 18 lines at the base): sha256 %s, want %s", got, want)
	}
	ms := strings.Index(mainJS, "    // GET api/hash-cost (admin only, read-only: it runs no check and writes nothing).")
	if ms < 0 {
		t.Fatal("loadHashCost is not where it was")
	}
	me := strings.Index(mainJS[ms:], "\n    },\n")
	if got, want := auditSHA(mainJS[ms:ms+me+len("\n    },\n")]), "f113499e68fed261fffbfa44b31d6bac9c13dc0fc1fc67c5b76e621089ed9477"; got != want {
		t.Errorf("loadHashCost (main.js, 25 lines at the base): sha256 %s, want %s", got, want)
	}
	if !strings.Contains(mainJS, "import { pad2, plural, formatLocal, daysSpan, HASH_STATES, hashBlockFor } from './hashblock.js'\n") {
		t.Errorf("the import of the hash block's builder changed")
	}
}
