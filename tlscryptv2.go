package main

// The client key of tls-crypt-v2 (SPEC.md of v0.5.0, sections 3 and 7). The server key lives in pki/tls-crypt-v2-server.key. A client's key is
// made when its config is downloaded: the panel runs the openvpn binary it already has with the server key, pastes the output into the config
// and forgets it. It is never stored and never logged. Any failure is an HTTP 503 with one plain sentence and no part of a config.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	tlsCryptV2ServerKeyFile = "tls-crypt-v2-server.key"
	// what the daemon accepts as metadata of a client key: "ERROR: metadata too long (800 bytes, max 733 bytes)"
	tlsCryptV2MetadataMax = 733
	// the key is 14 lines of about 850 bytes; anything much bigger is not a client key
	tlsCryptV2MintMaxOutput = 64 << 10

	tlsCryptV2ClientBegin = "-----BEGIN OpenVPN tls-crypt-v2 client key-----"
	tlsCryptV2ClientEnd   = "-----END OpenVPN tls-crypt-v2 client key-----"

	configMsgNoServerKey = "the client configuration cannot be made: this server has no tls-crypt-v2 server key (UPGRADING.md, v0.4.4 to v0.5.0)"
	configMsgMintFailed  = "the client configuration cannot be made: the tls-crypt-v2 key for it could not be produced on this server (see the admin log)"
	configMsgTemplate    = "the client template does not carry the tls-crypt-v2 block: update your template (UPGRADING.md)"
	configMsgTemplateErr = "the client configuration cannot be made: the client template failed (see the admin log)"
)

var (
	// the binary that makes the key: the one the panel image already has (Dockerfile.ovpn-admin installs openvpn). A variable so that a test
	// can put a stand-in there.
	openvpnBinary = "/usr/sbin/openvpn"
	// the clock of the metadata, for the tests
	tlsCryptV2Now = time.Now
	// the make of one key takes milliseconds; a hang must not hold a download (a variable: a test shortens it)
	tlsCryptV2MintTimeout = 10 * time.Second
)

// configUnavailableError is a failure to make a client configuration at all: the answer is HTTP 503 with Public() and no part of a config.
// Error() is what the admin audit trail records.
type configUnavailableError struct {
	detail string
	public string
}

func (e configUnavailableError) Error() string  { return e.detail }
func (e configUnavailableError) Public() string { return e.public }

// mintTLSCryptV2ClientKey makes a client key for one config download: the PEM block, ending in one newline. It never creates the server key
// and never falls back to anything else.
func mintTLSCryptV2ClientKey(username string) (string, error) {
	serverKey := pkiFile(tlsCryptV2ServerKeyFile)
	// Lstat, not Stat (F9): a symbolic link at the key path is refused here as it is by the start of the openvpn container and by the
	// import of a sync. A key that is a link can be repointed under a running server, and a server key has no use for that.
	fi, err := os.Lstat(serverKey)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		log.Errorf("tls-crypt-v2: no client key for %q: %s is missing, empty, a symbolic link or not a regular file", username, serverKey)
		return "", configUnavailableError{
			detail: "the tls-crypt-v2 server key is missing, empty, a symbolic link or not a regular file: no client configuration can be made",
			public: configMsgNoServerKey,
		}
	}

	// v1 <unix seconds> <user name>, base64 by the panel itself: openvpn takes an argument that is not base64 with exit 0 and no message
	meta := fmt.Sprintf("v1 %d %s", tlsCryptV2Now().Unix(), username)
	if len(meta) > tlsCryptV2MetadataMax {
		log.Errorf("tls-crypt-v2: no client key for %q: the metadata is %d bytes, the daemon takes at most %d", username, len(meta), tlsCryptV2MetadataMax)
		return "", configUnavailableError{detail: "the tls-crypt-v2 metadata is too long", public: configMsgMintFailed}
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(meta))

	// Not through runCommand: it logs the whole output of the command (here the key) and has no time limit. The key stays in memory; only
	// the exit status and stderr are logged.
	ctx, cancel := context.WithTimeout(context.Background(), tlsCryptV2MintTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, openvpnBinary, "--tls-crypt-v2", serverKey, "--genkey", "tls-crypt-v2-client", "", b64)
	var stdout, stderr cappedBuffer
	stdout.max, stderr.max = tlsCryptV2MintMaxOutput, 4096
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 2 * time.Second
	runErr := cmd.Run()
	if runErr != nil {
		code := -1
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		}
		why := "the command could not be run"
		switch {
		case ctx.Err() != nil:
			why = fmt.Sprintf("the command did not finish in %s", tlsCryptV2MintTimeout)
		case code >= 0:
			why = fmt.Sprintf("exit status %d", code)
		}
		// openvpn writes its errors to stdout (the log lines of the daemon, "<time> ERROR: ..."), not to stderr: the cause is the first of
		// those lines. Only that one line is logged; the rest of stdout may hold a key and is never logged.
		cause := openvpnErrorLine(stdout.String(), stderr.String())
		if cause == "" {
			cause = firstLine(strings.TrimSpace(stderr.String()))
		}
		log.Errorf("tls-crypt-v2: no client key for %q: %s: %s", username, why, cause)
		return "", configUnavailableError{detail: "the tls-crypt-v2 key could not be produced: " + why, public: configMsgMintFailed}
	}
	if stdout.overflow {
		log.Errorf("tls-crypt-v2: no client key for %q: the output is longer than %d bytes", username, tlsCryptV2MintMaxOutput)
		return "", configUnavailableError{detail: "the tls-crypt-v2 key could not be produced: unexpected output", public: configMsgMintFailed}
	}
	key, ok := tlsCryptV2ClientKeyPEM(stdout.String())
	if !ok {
		log.Errorf("tls-crypt-v2: no client key for %q: the output of openvpn is not one tls-crypt-v2 client key block", username)
		return "", configUnavailableError{detail: "the tls-crypt-v2 key could not be produced: unexpected output", public: configMsgMintFailed}
	}
	return key, nil
}

// openvpnErrorLine is the first line that holds "ERROR:" in the given outputs, from the word on and cut at 300 bytes; empty when there is none.
func openvpnErrorLine(outputs ...string) string {
	for _, out := range outputs {
		for _, l := range strings.Split(out, "\n") {
			if i := strings.Index(l, "ERROR:"); i >= 0 {
				l = strings.TrimSpace(l[i:])
				if len(l) > 300 {
					l = l[:300]
				}
				return l
			}
		}
	}
	return ""
}

// tlsCryptV2ClientKeyPEM accepts the output of the mint only when it is exactly one PEM block of the type "OpenVPN tls-crypt-v2 client key",
// from its BEGIN line to its END line, and nothing else. It returns the block with one newline at the end.
func tlsCryptV2ClientKeyPEM(out string) (string, bool) {
	out = strings.TrimSuffix(out, "\n")
	lines := strings.Split(out, "\n")
	if len(lines) < 3 || lines[0] != tlsCryptV2ClientBegin || lines[len(lines)-1] != tlsCryptV2ClientEnd {
		return "", false
	}
	for _, l := range lines[1 : len(lines)-1] {
		if l == "" {
			return "", false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
				return "", false
			}
		}
	}
	return out + "\n", true
}

// checkRenderedTLSCryptV2 is the check on the text after the template has run: it must hold the made key inside one <tls-crypt-v2> block, no
// <tls-auth> block and no tls-auth line. A custom template written for v0.4.4 names .TLS, which is gone, and fails here or in the template.
func checkRenderedTLSCryptV2(text, key string) error {
	const open, closeTag = "<tls-crypt-v2>", "</tls-crypt-v2>"
	if strings.Count(text, open) != 1 || strings.Count(text, closeTag) != 1 {
		return errors.New("the text has no single <tls-crypt-v2> block")
	}
	i, j := strings.Index(text, open), strings.Index(text, closeTag)
	if i > j || strings.TrimSpace(text[i+len(open):j]) != strings.TrimSpace(key) {
		return errors.New("the <tls-crypt-v2> block does not hold the key that was made")
	}
	if strings.Contains(strings.ToLower(text), "<tls-auth>") {
		return errors.New("the text holds a <tls-auth> block")
	}
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && strings.TrimPrefix(f[0], "--") == "tls-auth" {
			return errors.New("the text holds a tls-auth line")
		}
	}
	return nil
}

// cappedBuffer keeps at most max bytes and says whether it dropped any.
type cappedBuffer struct {
	bytes.Buffer
	max      int
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
			b.overflow = true
		} else {
			b.Buffer.Write(p)
		}
	} else if len(p) > 0 {
		b.overflow = true
	}
	return len(p), nil
}
