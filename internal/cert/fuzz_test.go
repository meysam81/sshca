package cert_test

import (
	"testing"
	"time"

	"github.com/meysam81/sshca/internal/cert"
)

// FuzzRequest feeds arbitrary operator input (profile, principal, key id and
// validity, all of which come straight from flags) to Validate and Issue. The
// properties: Issue never panics, agrees with Validate, and never mints a
// certificate that outlives the profile maximum.
func FuzzRequest(f *testing.F) {
	f.Add("operator", "operator", "alice", int64(8*time.Hour))
	f.Add("ci", "deploy", "ci-job", int64(time.Hour))
	f.Add("ci", "deploy", "ci-job", int64(time.Hour+1))
	f.Add("root", "", "", int64(-1))
	f.Add("", "a\x00b", "k", int64(1<<62))

	f.Fuzz(func(t *testing.T, profile, principal, keyID string, validity int64) {
		r := req(t)
		r.Profile = cert.Profile(profile)
		r.Principals = []string{principal}
		r.KeyID = keyID
		r.Validity = time.Duration(validity)

		verr := r.Validate()
		c, ierr := cert.Issue(newSigner(t), r)
		if (verr == nil) != (ierr == nil) {
			t.Fatalf("Validate error %v disagrees with Issue error %v", verr, ierr)
		}
		if ierr != nil {
			return
		}
		maxSeconds := uint64(8*60*60 + 5*60) // operator maximum plus the backdate
		if r.Profile == cert.CI {
			maxSeconds = 60*60 + 5*60
		}
		if lifetime := c.ValidBefore - c.ValidAfter; lifetime > maxSeconds {
			t.Fatalf("lifetime %ds exceeds %ds", lifetime, maxSeconds)
		}
	})
}
