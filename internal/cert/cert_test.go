package cert_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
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
		Now:        now,
	}
}

// lifetime is the certificate's validity window in seconds.
func lifetime(c *ssh.Certificate) uint64 { return c.ValidBefore - c.ValidAfter }

// failingSigner advertises a CA key and refuses to sign.
type failingSigner struct {
	ssh.Signer
	err error
}

func (s failingSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) { return nil, s.err }

// lyingSigner advertises one key and signs with another.
type lyingSigner struct {
	advertised ssh.PublicKey
	actual     ssh.Signer
}

func (s lyingSigner) PublicKey() ssh.PublicKey { return s.advertised }

func (s lyingSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.actual.Sign(r, data)
}

func TestIssueCertVerifies(t *testing.T) {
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
	if !bytes.Equal(c.SignatureKey.Marshal(), ca.PublicKey().Marshal()) {
		t.Error("SignatureKey is not the CA key")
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

func TestIssueExtensions(t *testing.T) {
	tests := []struct {
		name       string
		extensions []string
		want       []string
	}{
		{"none", nil, nil},
		{
			"terminal and port forwarding",
			[]string{"permit-pty", "permit-port-forwarding"},
			[]string{"permit-port-forwarding", "permit-pty"},
		},
		{
			"all six defined names",
			[]string{
				"permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding",
				"permit-pty", "permit-user-rc", "no-touch-required",
			},
			[]string{
				"no-touch-required", "permit-X11-forwarding", "permit-agent-forwarding",
				"permit-port-forwarding", "permit-pty", "permit-user-rc",
			},
		},
		{"vendor", []string{"foo@example.com"}, []string{"foo@example.com"}},
		{"vendor with dots and dashes", []string{"my-ext.v2@sub.example.com"}, []string{"my-ext.v2@sub.example.com"}},
		{"repeated", []string{"permit-pty", "permit-pty"}, []string{"permit-pty"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := req(t)
			r.Extensions = tt.extensions
			c, err := cert.Issue(newSigner(t), r)
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			if got := slices.Sorted(maps.Keys(c.Extensions)); !slices.Equal(got, tt.want) {
				t.Errorf("Extensions = %v, want %v", got, tt.want)
			}
			for name, value := range c.Extensions {
				if value != "" {
					t.Errorf("extension %s has value %q, want none", name, value)
				}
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
	ca := newSigner(t)
	existing, err := cert.Issue(ca, req(t))
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*cert.Request)
		want   string
	}{
		{"nil public key", func(r *cert.Request) { r.PublicKey = nil }, "public key"},
		{"certificate as public key", func(r *cert.Request) { r.PublicKey = existing }, "certificate"},
		{"no principal", func(r *cert.Request) { r.Principals = nil }, "principal"},
		{"empty principal", func(r *cert.Request) { r.Principals = []string{"operator", ""} }, "principal"},
		{"comma in principal", func(r *cert.Request) { r.Principals = []string{"operator,deploy"} }, "separately"},
		{"space in principal", func(r *cert.Request) { r.Principals = []string{"oper ator"} }, "principal"},
		{"newline in principal", func(r *cert.Request) { r.Principals = []string{"operator\nroot"} }, "principal"},
		{"NUL in principal", func(r *cert.Request) { r.Principals = []string{"oper\x00ator"} }, "principal"},
		{"escape in principal", func(r *cert.Request) { r.Principals = []string{"oper\x1bator"} }, "principal"},
		{"DEL in principal", func(r *cert.Request) { r.Principals = []string{"oper\x7fator"} }, "principal"},
		{
			"zero-width space in principal",
			func(r *cert.Request) { r.Principals = []string{"oper\u200bator"} },
			"principal",
		},
		{
			"right-to-left override in principal",
			func(r *cert.Request) { r.Principals = []string{"oper\u202eator"} },
			"principal",
		},
		{
			"non-breaking space in principal",
			func(r *cert.Request) { r.Principals = []string{"oper\u00a0ator"} },
			"principal",
		},
		{"invalid UTF-8 in principal", func(r *cert.Request) { r.Principals = []string{"oper\xffator"} }, "principal"},
		{"empty key id", func(r *cert.Request) { r.KeyID = "" }, "key id"},
		{"NUL in key id", func(r *cert.Request) { r.KeyID = "ali\x00ce" }, "key id"},
		{"escape in key id", func(r *cert.Request) { r.KeyID = "ali\x1b[2Jce" }, "key id"},
		{"tab in key id", func(r *cert.Request) { r.KeyID = "ali\tce" }, "key id"},
		{"right-to-left override in key id", func(r *cert.Request) { r.KeyID = "ali\u202ece" }, "key id"},
		{"zero-width space in key id", func(r *cert.Request) { r.KeyID = "ali\u200bce" }, "key id"},
		{"invalid UTF-8 in key id", func(r *cert.Request) { r.KeyID = "ali\xffce" }, "key id"},
		{
			"control character in key id",
			func(r *cert.Request) { r.KeyID = "alice\nAccepted publickey for root" },
			"key id",
		},
		{"zero validity", func(r *cert.Request) { r.Validity = 0 }, "validity"},
		{"negative validity", func(r *cert.Request) { r.Validity = -time.Hour }, "validity"},
		{"sub-second validity", func(r *cert.Request) { r.Validity = 999 * time.Millisecond }, "at least 1s"},
		{"zero time", func(r *cert.Request) { r.Now = time.Time{} }, "time"},
		{"empty extension", func(r *cert.Request) { r.Extensions = []string{""} }, "extension"},
		{"unknown extension", func(r *cert.Request) { r.Extensions = []string{"pty"} }, "permit-pty"},
		{"wrong case", func(r *cert.Request) { r.Extensions = []string{"permit-PTY"} }, "permit-pty"},
		{
			"lower-case X11",
			func(r *cert.Request) { r.Extensions = []string{"permit-x11-forwarding"} },
			"permit-X11-forwarding",
		},
		{
			"comma-joined extensions",
			func(r *cert.Request) { r.Extensions = []string{"foo@example.com,permit-pty"} },
			"extension",
		},
		{"vendor without name", func(r *cert.Request) { r.Extensions = []string{"@example.com"} }, "extension"},
		{"vendor without domain", func(r *cert.Request) { r.Extensions = []string{"foo@"} }, "extension"},
		{"vendor with two at signs", func(r *cert.Request) { r.Extensions = []string{"a@b@c"} }, "extension"},
		{"vendor with a space", func(r *cert.Request) { r.Extensions = []string{"a b@example.com"} }, "extension"},
		{
			"valid extension then a bad one",
			func(r *cert.Request) { r.Extensions = []string{"permit-pty", "nope"} },
			`"nope"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := req(t)
			tt.mutate(&r)
			verr := r.Validate()
			if verr == nil || !strings.Contains(verr.Error(), tt.want) {
				t.Errorf("Validate error = %v, want one mentioning %q", verr, tt.want)
			}
			c, ierr := cert.Issue(ca, r)
			if ierr == nil || !strings.Contains(ierr.Error(), tt.want) {
				t.Errorf("Issue error = %v, want one mentioning %q", ierr, tt.want)
			}
			if c != nil {
				t.Error("Issue returned a certificate with its error")
			}
		})
	}
}

func TestIssueAcceptsKeyIDWithSpacesAndColons(t *testing.T) {
	r := req(t)
	r.KeyID = "operator:meysam:2026-12-04T05:10:53Z run 7"
	c, err := cert.Issue(newSigner(t), r)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if c.KeyId != r.KeyID {
		t.Errorf("KeyId = %q, want %q", c.KeyId, r.KeyID)
	}
}

// TestIssueAcceptsNonASCII: names outside ASCII are text like any other.
func TestIssueAcceptsNonASCII(t *testing.T) {
	r := req(t)
	r.Principals = []string{"jürgen", "операторы", "运维"}
	r.KeyID = "jürgen's laptop — 2026"
	c, err := cert.Issue(newSigner(t), r)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !slices.Equal(c.ValidPrincipals, r.Principals) || c.KeyId != r.KeyID {
		t.Errorf("certificate carries %v and %q, want %v and %q", c.ValidPrincipals, c.KeyId, r.Principals, r.KeyID)
	}
}

func TestIssueKeepsPrincipalOrder(t *testing.T) {
	r := req(t)
	r.Principals = []string{"operator", "deploy", "user@example.com"}
	c, err := cert.Issue(newSigner(t), r)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !slices.Equal(c.ValidPrincipals, r.Principals) {
		t.Errorf("ValidPrincipals = %v, want %v", c.ValidPrincipals, r.Principals)
	}
}

func TestIssueOneSecond(t *testing.T) {
	r := req(t)
	r.Validity = time.Second
	c, err := cert.Issue(newSigner(t), r)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if got := lifetime(c); got != 301 {
		t.Errorf("lifetime = %ds, want 301 (1s plus the 5m backdate)", got)
	}
}

// TestIssueLongValidity: nothing caps the validity. The caller chooses it and
// the provider decides who may sign.
func TestIssueLongValidity(t *testing.T) {
	r := req(t)
	r.Validity = 100 * 365 * 24 * time.Hour
	c, err := cert.Issue(newSigner(t), r)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if got, want := lifetime(c), uint64(r.Validity.Seconds())+300; got != want {
		t.Errorf("lifetime = %ds, want %ds", got, want)
	}
}

func TestIssueSignerFails(t *testing.T) {
	errDown := errors.New("provider is down")
	c, err := cert.Issue(failingSigner{Signer: newSigner(t), err: errDown}, req(t))
	if !errors.Is(err, errDown) {
		t.Errorf("Issue error = %v, want one wrapping %v", err, errDown)
	}
	if c != nil {
		t.Error("Issue returned a certificate with its error")
	}
}

// TestIssueRefusesUnverifiableSignature: a provider whose signature its own
// public key does not verify never yields a certificate.
func TestIssueRefusesUnverifiableSignature(t *testing.T) {
	ca := lyingSigner{advertised: newSigner(t).PublicKey(), actual: newSigner(t)}
	c, err := cert.Issue(ca, req(t))
	if err == nil || !strings.Contains(err.Error(), "verify") {
		t.Errorf("Issue error = %v, want one mentioning verify", err)
	}
	if c != nil {
		t.Error("Issue returned a certificate with its error")
	}
}

// TestIssueWithOtherCAKeyTypes: nothing here assumes the CA is an Ed25519 key.
// The certificate's type follows the key being certified, and the CA signs
// with whatever algorithm its own key calls for.
func TestIssueWithOtherCAKeyTypes(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-521 key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	tests := []struct {
		name       string
		key        crypto.Signer
		wantFormat string
	}{
		{"ECDSA P-256", p256, ssh.KeyAlgoECDSA256},
		{"ECDSA P-384", p384, ssh.KeyAlgoECDSA384},
		{"ECDSA P-521", p521, ssh.KeyAlgoECDSA521},
		// The SSH library signs a certificate with SHA-256 for an RSA CA
		// unless the signer restricts its algorithms; never with SHA-1.
		{"RSA 3072", rsaKey, ssh.KeyAlgoRSASHA256},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ca, err := ssh.NewSignerFromSigner(tt.key)
			if err != nil {
				t.Fatalf("signer: %v", err)
			}
			c, err := cert.Issue(ca, req(t))
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			if c.Signature.Format != tt.wantFormat {
				t.Errorf("Signature.Format = %q, want %q", c.Signature.Format, tt.wantFormat)
			}
			if got := c.Type(); got != ssh.CertAlgoED25519v01 {
				t.Errorf("certificate type = %q, want %q (the certified key is Ed25519)", got, ssh.CertAlgoED25519v01)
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
