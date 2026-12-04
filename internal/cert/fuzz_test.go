package cert_test

import (
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/meysam81/sshca/internal/cert"
)

// FuzzRequest feeds arbitrary caller input (extension, principal, key id and
// validity, all of which come straight from flags) to Validate and Issue. An
// empty extension means none was asked for. The properties: Issue never
// panics, succeeds exactly when Validate does, and a certificate it mints
// carries what was asked and nothing else.
func FuzzRequest(f *testing.F) {
	f.Add("permit-pty", "operator", "alice", int64(8*time.Hour))
	f.Add("", "deploy", "ci-job", int64(time.Hour))
	f.Add("foo@example.com", "p", "k", int64(time.Second))
	f.Add("", "p", "k", int64(time.Second-1))
	f.Add("root", "", "", int64(-1))
	f.Add("permit-PTY", "a\x00b", "k", int64(1<<62))
	f.Add("permit-pty", "a,b", "k", int64(time.Hour))
	f.Add("", "a\u200bb", "k\u202e", int64(time.Hour))
	f.Add("", "a\xffb", "k\xff", int64(time.Hour))

	f.Fuzz(func(t *testing.T, extension, principal, keyID string, validity int64) {
		r := req(t)
		r.Principals = []string{principal}
		r.KeyID = keyID
		r.Validity = time.Duration(validity)
		if extension != "" {
			r.Extensions = []string{extension}
		}

		verr := r.Validate()
		c, ierr := cert.Issue(newSigner(t), r)
		if (verr == nil) != (ierr == nil) {
			t.Fatalf("Validate error %v disagrees with Issue error %v", verr, ierr)
		}
		if ierr != nil {
			return
		}
		// Compared as signed integers: both sides are far below 2^63.
		got := int64(c.ValidBefore - c.ValidAfter) //nolint:gosec // a lifetime in seconds fits int64
		if want := validity/int64(time.Second) + 300; got != want {
			t.Fatalf("lifetime %ds, want %ds (validity plus the backdate)", got, want)
		}
		for name := range c.Extensions {
			if !slices.Contains(r.Extensions, name) {
				t.Fatalf("certificate grants %q, which was not asked for", name)
			}
		}
		if len(c.Extensions) != len(r.Extensions) {
			t.Fatalf("certificate grants %v, asked for %v", c.Extensions, r.Extensions)
		}
		for _, text := range []string{principal, keyID} {
			if !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) {
				t.Fatalf("certificate issued for %q, which does not print as written", text)
			}
		}
		if !slices.Equal(c.ValidPrincipals, r.Principals) || c.KeyId != keyID {
			t.Fatalf("principals %v and key id %q, asked for %v and %q", c.ValidPrincipals, c.KeyId, r.Principals, keyID)
		}
	})
}
