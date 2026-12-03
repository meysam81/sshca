package cert_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"maps"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/cert"
)

var now = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return s
}

func newPub(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	return k
}

func req(t *testing.T) cert.Request {
	t.Helper()
	return cert.Request{
		PublicKey:  newPub(t),
		Principals: []string{"operator"},
		KeyID:      "alice",
		Validity:   8 * time.Hour,
		Profile:    cert.Operator,
		Now:        now,
	}
}

func TestIssueOperatorCertVerifies(t *testing.T) {
	ca := newSigner(t)
	c, err := cert.Issue(ca, req(t))
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), ca.PublicKey().Marshal())
		},
		Clock: func() time.Time { return now },
	}
	if err := checker.CheckCert("operator", c); err != nil {
		t.Errorf("CheckCert(operator): %v", err)
	}
	if err := checker.CheckCert("root", c); err == nil {
		t.Error("CheckCert(root) succeeded; want error")
	}
}

func TestIssueBackdatesFiveMinutes(t *testing.T) {
	r := req(t)
	c, err := cert.Issue(newSigner(t), r)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if want := uint64(now.Add(-5 * time.Minute).Unix()); c.ValidAfter != want { //nolint:gosec // test timestamps are positive
		t.Errorf("ValidAfter = %d, want %d", c.ValidAfter, want)
	}
	if want := uint64(now.Add(r.Validity).Unix()); c.ValidBefore != want { //nolint:gosec // test timestamps are positive
		t.Errorf("ValidBefore = %d, want %d", c.ValidBefore, want)
	}
}

func TestIssueProfileExtensions(t *testing.T) {
	tests := []struct {
		profile cert.Profile
		want    map[string]string
	}{
		{cert.Operator, map[string]string{"permit-pty": "", "permit-port-forwarding": ""}},
		{cert.CI, map[string]string{"permit-port-forwarding": ""}},
	}
	for _, tt := range tests {
		t.Run(string(tt.profile), func(t *testing.T) {
			r := req(t)
			r.Profile = tt.profile
			r.Validity = time.Hour
			c, err := cert.Issue(newSigner(t), r)
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			if !maps.Equal(c.Extensions, tt.want) {
				t.Errorf("Extensions = %v, want %v", c.Extensions, tt.want)
			}
			if len(c.CriticalOptions) != 0 {
				t.Errorf("CriticalOptions = %v, want none", c.CriticalOptions)
			}
			if c.CertType != ssh.UserCert {
				t.Errorf("CertType = %d, want UserCert", c.CertType)
			}
			if c.KeyId != r.KeyID {
				t.Errorf("KeyId = %q, want %q", c.KeyId, r.KeyID)
			}
		})
	}
}

func TestIssueRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*cert.Request)
	}{
		{"empty principals", func(r *cert.Request) { r.Principals = nil }},
		{"empty principal", func(r *cert.Request) { r.Principals = []string{"operator", ""} }},
		{"empty key id", func(r *cert.Request) { r.KeyID = "" }},
		{"zero validity", func(r *cert.Request) { r.Validity = 0 }},
		{"operator over 8h", func(r *cert.Request) { r.Validity = 8*time.Hour + time.Minute }},
		{"ci over 1h", func(r *cert.Request) { r.Profile = cert.CI; r.Validity = 61 * time.Minute }},
		{"unknown profile", func(r *cert.Request) { r.Profile = "root" }},
		{"nil public key", func(r *cert.Request) { r.PublicKey = nil }},
	}
	ca := newSigner(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := req(t)
			tt.mutate(&r)
			if err := r.Validate(); err == nil {
				t.Error("Validate succeeded; want error")
			}
			if _, err := cert.Issue(ca, r); err == nil {
				t.Error("Issue succeeded; want error")
			}
		})
	}
}

func TestIssueSerialsDiffer(t *testing.T) {
	ca := newSigner(t)
	r := req(t)
	a, err := cert.Issue(ca, r)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	b, err := cert.Issue(ca, r)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if a.Serial == b.Serial {
		t.Errorf("serials equal: %d", a.Serial)
	}
}
