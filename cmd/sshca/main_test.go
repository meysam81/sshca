package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/cert"
	"github.com/meysam81/sshca/internal/kmssigner/kmssignertest"
)

func newFake(t *testing.T) *kmssignertest.Fake {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return &kmssignertest.Fake{Key: priv, KeySpec: types.KeySpecEccNistEdwards25519}
}

func TestPubkeyFormat(t *testing.T) {
	f := newFake(t)
	var out bytes.Buffer
	if err := run(t.Context(), []string{"pubkey", "--key", "alias/ssh-ca"}, &out, f); err != nil {
		t.Fatalf("run: %v", err)
	}
	got, comment, _, _, err := ssh.ParseAuthorizedKey(out.Bytes())
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	if comment != "ssh-ca" {
		t.Errorf("comment = %q, want ssh-ca", comment)
	}
	want, err := ssh.NewPublicKey(f.Key.Public())
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	if !bytes.Equal(got.Marshal(), want.Marshal()) {
		t.Error("printed key differs from the fake's key")
	}
}

func TestSignWritesCert(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	pubPath := filepath.Join(dir, "id_ed25519.pub")
	if err = os.WriteFile(pubPath, ssh.MarshalAuthorizedKey(sshPub), 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	args := []string{
		"sign", "--key", "alias/ssh-ca", "--pubkey", pubPath,
		"--principal", "operator", "--principal", "deploy",
		"--validity", "1h", "--key-id", "alice",
		"--extension", "permit-pty", "--extension", "permit-port-forwarding",
	}
	if err = run(t.Context(), args, &bytes.Buffer{}, f); err != nil {
		t.Fatalf("run: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "id_ed25519-cert.pub")) //nolint:gosec // path built from t.TempDir
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	c, ok := parsed.(*ssh.Certificate)
	if !ok {
		t.Fatalf("parsed %T, want *ssh.Certificate", parsed)
	}
	if got := strings.Join(c.ValidPrincipals, ","); got != "operator,deploy" {
		t.Errorf("principals = %q", got)
	}
	caPub, err := ssh.NewPublicKey(f.Key.Public())
	if err != nil {
		t.Fatalf("CA public key: %v", err)
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), caPub.Marshal()) },
		Clock:           time.Now,
	}
	if err := checker.CheckCert("operator", c); err != nil {
		t.Errorf("CheckCert(operator): %v", err)
	}
	if err := checker.CheckCert("root", c); err == nil {
		t.Error("CheckCert(root) succeeded; want error")
	}
	wantExt := map[string]string{"permit-pty": "", "permit-port-forwarding": ""}
	if !maps.Equal(c.Extensions, wantExt) {
		t.Errorf("Extensions = %v, want %v", c.Extensions, wantExt)
	}
	if c.KeyId != "alice" {
		t.Errorf("KeyId = %q, want alice", c.KeyId)
	}
}

func TestConfigOptions(t *testing.T) {
	if got := len(configOptions("some-profile")); got != 1 {
		t.Errorf("profile set: %d options, want 1", got)
	}
	if got := len(configOptions("")); got != 0 {
		t.Errorf("profile unset: %d options, want 0", got)
	}
}

// countingFake counts GetPublicKey calls; Fake.LastSign records Sign.
type countingFake struct {
	*kmssignertest.Fake
	getPublicKey int
}

func (c *countingFake) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	c.getPublicKey++
	return c.Fake.GetPublicKey(ctx, in, opts...)
}

func writePub(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519.pub")
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(sshPub), 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	return path
}

// writeCert writes a certificate where a public key is expected and returns
// its path.
func writeCert(t *testing.T) string {
	t.Helper()
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	data, err := os.ReadFile(writePub(t)) //nolint:gosec // path built from t.TempDir
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	c, err := cert.Issue(ca, cert.Request{
		PublicKey: pub, Principals: []string{"p"}, KeyID: "k", Validity: time.Hour, Now: time.Now(),
	})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519-cert.pub")
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(c), 0o600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	return path
}

// TestSignRejectsBeforeCA: a request that cannot be issued fails for that
// reason, before the CA is touched.
func TestSignRejectsBeforeCA(t *testing.T) {
	// base is a request that would be issued; each row overrides part of it.
	base := map[string][]string{
		"--principal": {"p"},
		"--validity":  {"1h"},
		"--key-id":    {"k"},
	}
	tests := []struct {
		name     string
		override map[string][]string
		pubkey   func(*testing.T) string
		want     string
	}{
		{"unknown extension", map[string][]string{"--extension": {"pty"}}, writePub, "extension"},
		{"zero validity", map[string][]string{"--validity": {"0s"}}, writePub, "validity"},
		{"comma-joined principals", map[string][]string{"--principal": {"operator,deploy"}}, writePub, "separately"},
		{"certificate as public key", nil, writeCert, "certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &countingFake{Fake: newFake(t)}
			args := []string{"sign", "--key", "alias/a", "--pubkey", tt.pubkey(t)}
			for _, name := range []string{"--principal", "--validity", "--key-id", "--extension"} {
				values, ok := tt.override[name]
				if !ok {
					values = base[name]
				}
				for _, v := range values {
					args = append(args, name, v)
				}
			}
			err := run(t.Context(), args, &bytes.Buffer{}, f)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("run error = %v, want one mentioning %q", err, tt.want)
			}
			if f.LastSign != nil {
				t.Error("KMS Sign was called")
			}
			if f.getPublicKey != 0 {
				t.Errorf("KMS GetPublicKey called %d times, want 0", f.getPublicKey)
			}
		})
	}
}

func TestVersion(t *testing.T) {
	oldVersion, oldCommit, oldDate := version, commit, date
	t.Cleanup(func() { version, commit, date = oldVersion, oldCommit, oldDate })
	version, commit, date = "1.2.3", "abc1234", "2026-01-02T03:04:05Z"

	for _, arg := range []string{"version", "--version"} {
		var out bytes.Buffer
		// A nil KMS client proves the version path never touches AWS.
		if err := run(t.Context(), []string{arg}, &out, nil); err != nil {
			t.Fatalf("run %s: %v", arg, err)
		}
		if want := "sshca 1.2.3 (commit abc1234, built 2026-01-02T03:04:05Z)\n"; out.String() != want {
			t.Errorf("%s output = %q, want %q", arg, out.String(), want)
		}
	}
}
