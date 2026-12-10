package sshca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/awskms"
	"github.com/meysam81/sshca/internal/cert"
)

// fakeCA is a provider for tests, backed by a local Ed25519 key. It records
// how it was used and can be told to fail.
type fakeCA struct {
	signer ssh.Signer
	// err, when set, fails open.
	err error
	// signErr, when set, makes the signer open returns fail.
	signErr error
	// delay is how long open takes, as a slow credential refresh would.
	delay time.Duration
	// refs are the key references open was called with.
	refs []string
}

func newFakeCA(t *testing.T) *fakeCA {
	t.Helper()
	return &fakeCA{signer: newSigner(t)}
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return signer
}

func (f *fakeCA) open(ctx context.Context, ref string) (ssh.Signer, error) {
	f.refs = append(f.refs, ref)
	time.Sleep(f.delay)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.err != nil {
		return nil, f.err
	}
	if f.signErr != nil {
		return brokenSigner{Signer: f.signer, err: f.signErr}, nil
	}
	return f.signer, nil
}

// providers is a registry holding only this fake, under the name "fake".
func (f *fakeCA) providers() map[string]opener {
	return map[string]opener{"fake": f.open}
}

// brokenSigner advertises a key and fails to sign with it.
type brokenSigner struct {
	ssh.Signer
	err error
}

func (s brokenSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) { return nil, s.err }

// lyingSigner advertises one key and signs with another.
type lyingSigner struct {
	advertised ssh.PublicKey
	actual     ssh.Signer
}

func (s lyingSigner) PublicKey() ssh.PublicKey { return s.advertised }

func (s lyingSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.actual.Sign(r, data)
}

// failingWriter fails every write.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func newPublicKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	return sshPub
}

// writeFile writes data as name in a fresh directory and returns its path.
func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// writePub writes a fresh public key and returns its path.
func writePub(t *testing.T) string {
	t.Helper()
	return writeFile(t, "id_ed25519.pub", ssh.MarshalAuthorizedKey(newPublicKey(t)))
}

// writeCertAsPub writes a certificate where a public key is expected.
func writeCertAsPub(t *testing.T) string {
	t.Helper()
	c, err := cert.Issue(newSigner(t), cert.Request{
		PublicKey: newPublicKey(t), Principals: []string{"p"}, KeyID: "k", Validity: time.Hour, Now: time.Now(),
	})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	return writeFile(t, "id_ed25519-cert.pub", ssh.MarshalAuthorizedKey(c))
}

// writePrivateKey writes a private key where a public key is expected. It is
// generated here: no key material is checked in.
func writePrivateKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	return writeFile(t, "id_ed25519", pem.EncodeToMemory(block))
}

// writeTwoKeys writes two public keys where one is expected.
func writeTwoKeys(t *testing.T) string {
	t.Helper()
	data := append(ssh.MarshalAuthorizedKey(newPublicKey(t)), ssh.MarshalAuthorizedKey(newPublicKey(t))...)
	return writeFile(t, "two.pub", data)
}

// signArgs is a `sshca sign` command line. An empty field leaves its flag out.
type signArgs struct {
	ca, pubkey, validity, keyID, out string
	principals, extensions           []string
	// extra is appended as is.
	extra []string
}

// validSign is a command line that signs, against the provider "fake".
func validSign(t *testing.T) signArgs {
	t.Helper()
	return signArgs{
		ca:         "fake:alias/ssh-ca",
		pubkey:     writePub(t),
		validity:   "1h",
		keyID:      "alice",
		out:        filepath.Join(t.TempDir(), "cert.pub"),
		principals: []string{"alice"},
	}
}

func (a signArgs) args() []string {
	args := []string{"sign"}
	for _, f := range []struct{ name, value string }{
		{"--ca", a.ca}, {"--pubkey", a.pubkey}, {"--validity", a.validity}, {"--key-id", a.keyID}, {"--out", a.out},
	} {
		if f.value != "" {
			args = append(args, f.name, f.value)
		}
	}
	for _, p := range a.principals {
		args = append(args, "--principal", p)
	}
	for _, e := range a.extensions {
		args = append(args, "--extension", e)
	}
	return append(args, a.extra...)
}

func readCert(t *testing.T, path string) *ssh.Certificate {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // path built from t.TempDir
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	c, ok := parsed.(*ssh.Certificate)
	if !ok {
		t.Fatalf("parsed %T, want *ssh.Certificate", parsed)
	}
	return c
}

// assertNoLeftovers fails if dir holds anything but the named files.
func assertNoLeftovers(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Name())
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s holds %v, want %v", dir, got, want)
	}
}

// TestProvidersRegistry: the shipped registry names AWS KMS and nothing else,
// and the name leads to that provider's Open. What Open does with a key is
// tested in its own package, through the SDK.
func TestProvidersRegistry(t *testing.T) {
	if got := slices.Sorted(maps.Keys(providers)); !slices.Equal(got, []string{"awskms"}) {
		t.Errorf("providers = %v, want [awskms]", got)
	}
	// Functions do not compare, their code pointers do.
	got := reflect.ValueOf(providers["awskms"]).Pointer()
	if want := reflect.ValueOf(awskms.Open).Pointer(); got != want {
		t.Error(`providers["awskms"] is not awskms.Open`)
	}
}

func TestPubkey(t *testing.T) {
	fake := newFakeCA(t)
	var out bytes.Buffer
	if err := run(t.Context(), []string{"pubkey", "--ca", "fake:alias/ssh-ca"}, &out, fake.providers()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if n := strings.Count(out.String(), "\n"); n != 1 || !strings.HasSuffix(out.String(), "\n") {
		t.Errorf("output is not one line: %q", out.String())
	}
	got, comment, _, _, err := ssh.ParseAuthorizedKey(out.Bytes())
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	if comment != "ssh-ca" {
		t.Errorf("comment = %q, want ssh-ca", comment)
	}
	if !bytes.Equal(got.Marshal(), fake.signer.PublicKey().Marshal()) {
		t.Error("printed key differs from the CA's key")
	}
	if !slices.Equal(fake.refs, []string{"alias/ssh-ca"}) {
		t.Errorf("provider was given %q, want [alias/ssh-ca]", fake.refs)
	}
}

func TestPubkeyRejects(t *testing.T) {
	errDenied := errors.New("access denied")
	tests := []struct {
		name string
		args []string
		err  error
		want string
	}{
		{"no --ca", nil, nil, "--ca"},
		{"an old-style reference", []string{"--ca", "alias/ssh-ca"}, nil, "<provider>:<key reference>"},
		{"an unknown provider", []string{"--ca", "nope:x"}, nil, `unknown provider "nope"`},
		{"a provider that fails", []string{"--ca", "fake:alias/x"}, errDenied, "fake:alias/x"},
		{"a stray argument", []string{"--ca", "fake:alias/x", "extra"}, nil, `unexpected argument "extra"`},
		{"the removed --key flag", []string{"--key", "alias/x"}, nil, "-key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeCA(t)
			fake.err = tt.err
			var out bytes.Buffer
			err := run(t.Context(), append([]string{"pubkey"}, tt.args...), &out, fake.providers())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("run error = %v, want one mentioning %q", err, tt.want)
			}
			if out.Len() != 0 {
				t.Errorf("printed %q with the error", out.String())
			}
		})
	}
}

func TestPubkeyWriteFails(t *testing.T) {
	errClosed := errors.New("stdout is closed")
	fake := newFakeCA(t)
	err := run(t.Context(), []string{"pubkey", "--ca", "fake:alias/x"}, failingWriter{errClosed}, fake.providers())
	if !errors.Is(err, errClosed) {
		t.Errorf("run error = %v, want %v", err, errClosed)
	}
}

func TestSign(t *testing.T) {
	fake := newFakeCA(t)
	a := validSign(t)
	a.out = ""
	a.principals = []string{"operator", "deploy"}
	a.extensions = []string{"permit-pty", "permit-port-forwarding"}
	var out bytes.Buffer
	if err := run(t.Context(), a.args(), &out, fake.providers()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("sign printed %q, want nothing", out.String())
	}
	c := readCert(t, filepath.Join(filepath.Dir(a.pubkey), "id_ed25519-cert.pub"))
	if !slices.Equal(c.ValidPrincipals, []string{"operator", "deploy"}) {
		t.Errorf("principals = %v", c.ValidPrincipals)
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(k ssh.PublicKey) bool {
			return bytes.Equal(k.Marshal(), fake.signer.PublicKey().Marshal())
		},
		Clock: time.Now,
	}
	if err := checker.CheckCert("deploy", c); err != nil {
		t.Errorf("CheckCert(deploy): %v", err)
	}
	if err := checker.CheckCert("root", c); err == nil {
		t.Error("CheckCert(root) succeeded; want error")
	}
	if !bytes.Equal(c.SignatureKey.Marshal(), fake.signer.PublicKey().Marshal()) {
		t.Error("certificate is not signed by the CA")
	}
	wantExt := map[string]string{"permit-pty": "", "permit-port-forwarding": ""}
	if !maps.Equal(c.Extensions, wantExt) {
		t.Errorf("Extensions = %v, want %v", c.Extensions, wantExt)
	}
	if c.KeyId != "alice" {
		t.Errorf("KeyId = %q, want alice", c.KeyId)
	}
	if got := c.ValidBefore - c.ValidAfter; got != 3900 {
		t.Errorf("lifetime = %ds, want 3900 (1h plus the 5m backdate)", got)
	}
	if !slices.Equal(fake.refs, []string{"alias/ssh-ca"}) {
		t.Errorf("provider was given %q, want [alias/ssh-ca]", fake.refs)
	}
}

// TestSignCountsValidityFromSigning: a CA that takes long to open does not eat
// into the validity. The clock is synctest's, so the hour passes instantly.
func TestSignCountsValidityFromSigning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fake := newFakeCA(t)
		fake.delay = time.Hour
		a := validSign(t)
		start := time.Now()
		if err := run(t.Context(), a.args(), &bytes.Buffer{}, fake.providers()); err != nil {
			t.Fatalf("run: %v", err)
		}
		c := readCert(t, a.out)
		signedAt := start.Add(time.Hour)
		if want := uint64(signedAt.Add(-5 * time.Minute).Unix()); c.ValidAfter != want { //nolint:gosec // test timestamps are positive
			t.Errorf("ValidAfter = %d, want %d (5m before the CA answered)", c.ValidAfter, want)
		}
		if want := uint64(signedAt.Add(time.Hour).Unix()); c.ValidBefore != want { //nolint:gosec // test timestamps are positive
			t.Errorf("ValidBefore = %d, want %d (1h after the CA answered)", c.ValidBefore, want)
		}
	})
}

// TestSignGrantsNothingByDefault: without --extension the certificate is valid
// and carries no permission.
func TestSignGrantsNothingByDefault(t *testing.T) {
	fake := newFakeCA(t)
	a := validSign(t)
	if err := run(t.Context(), a.args(), &bytes.Buffer{}, fake.providers()); err != nil {
		t.Fatalf("run: %v", err)
	}
	c := readCert(t, a.out)
	if len(c.Extensions) != 0 {
		t.Errorf("Extensions = %v, want none", c.Extensions)
	}
	if len(c.CriticalOptions) != 0 {
		t.Errorf("CriticalOptions = %v, want none", c.CriticalOptions)
	}
}

// TestSignPubkeyWithoutSuffix: a public key not named *.pub still gets a
// certificate beside it.
func TestSignPubkeyWithoutSuffix(t *testing.T) {
	fake := newFakeCA(t)
	a := validSign(t)
	a.out = ""
	a.pubkey = writeFile(t, "mykey", ssh.MarshalAuthorizedKey(newPublicKey(t)))
	if err := run(t.Context(), a.args(), &bytes.Buffer{}, fake.providers()); err != nil {
		t.Fatalf("run: %v", err)
	}
	readCert(t, a.pubkey+"-cert.pub")
}

// TestSignRejectsBeforeCA: a command line that cannot be honored fails for
// that reason, before the CA is touched and before anything is written.
func TestSignRejectsBeforeCA(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, *signArgs)
		want   string
	}{
		{"no --ca", func(_ *testing.T, a *signArgs) { a.ca = "" }, "--ca"},
		{
			"an old-style reference",
			func(_ *testing.T, a *signArgs) { a.ca = "alias/ssh-ca" },
			"<provider>:<key reference>",
		},
		{
			"a bare ARN",
			func(_ *testing.T, a *signArgs) { a.ca = "arn:aws:kms:eu-central-1:111122223333:key/abc" },
			`unknown provider "arn", known: fake; --ca is <provider>:<key reference>`,
		},
		{"an unknown provider", func(_ *testing.T, a *signArgs) { a.ca = "nope:x" }, `unknown provider "nope"`},
		{
			"whitespace in the reference",
			func(_ *testing.T, a *signArgs) { a.ca = "fake:alias/a b" },
			"<provider>:<key reference>",
		},
		{"no --pubkey", func(_ *testing.T, a *signArgs) { a.pubkey = "" }, "--pubkey"},
		{
			"a missing public key file",
			func(t *testing.T, a *signArgs) { a.pubkey = filepath.Join(t.TempDir(), "absent.pub") },
			"absent.pub",
		},
		{
			"an unreadable public key file",
			func(t *testing.T, a *signArgs) {
				if os.Getuid() == 0 {
					t.Skip("root reads any file")
				}
				a.pubkey = writeFile(t, "locked.pub", ssh.MarshalAuthorizedKey(newPublicKey(t)))
				if err := os.Chmod(a.pubkey, 0); err != nil {
					t.Fatalf("chmod: %v", err)
				}
			},
			"locked.pub",
		},
		{
			"an empty public key file",
			func(t *testing.T, a *signArgs) { a.pubkey = writeFile(t, "empty.pub", nil) },
			"empty.pub",
		},
		{
			"a private key as the public key",
			func(t *testing.T, a *signArgs) { a.pubkey = writePrivateKey(t) },
			"id_ed25519",
		},
		{"two keys in the file", func(t *testing.T, a *signArgs) { a.pubkey = writeTwoKeys(t) }, "more than one key"},
		{"a certificate as the public key", func(t *testing.T, a *signArgs) { a.pubkey = writeCertAsPub(t) }, "certificate"},
		{"--out is the public key", func(_ *testing.T, a *signArgs) { a.out = a.pubkey }, "public key itself"},
		{
			"--out is the public key by another path",
			func(_ *testing.T, a *signArgs) {
				a.out = filepath.Join(filepath.Dir(a.pubkey), ".", "..", filepath.Base(filepath.Dir(a.pubkey)), "id_ed25519.pub")
			},
			"public key itself",
		},
		{
			"--out is a symlink to the public key",
			func(t *testing.T, a *signArgs) {
				a.out = filepath.Join(t.TempDir(), "link.pub")
				if err := os.Symlink(a.pubkey, a.out); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
			"public key itself",
		},
		{"no principal", func(_ *testing.T, a *signArgs) { a.principals = nil }, "principal"},
		{
			"comma-joined principals",
			func(_ *testing.T, a *signArgs) { a.principals = []string{"operator,deploy"} },
			"separately",
		},
		{"no key id", func(_ *testing.T, a *signArgs) { a.keyID = "" }, "key id"},
		{"no validity", func(_ *testing.T, a *signArgs) { a.validity = "" }, "validity"},
		{"zero validity", func(_ *testing.T, a *signArgs) { a.validity = "0s" }, "validity"},
		{"validity in days", func(_ *testing.T, a *signArgs) { a.validity = "1d" }, "8h"},
		{"validity without a unit", func(_ *testing.T, a *signArgs) { a.validity = "8" }, "8h"},
		{"an unknown extension", func(_ *testing.T, a *signArgs) { a.extensions = []string{"pty"} }, "permit-pty"},
		{
			"a stray argument",
			func(_ *testing.T, a *signArgs) { a.extra = []string{"extra"} },
			`unexpected argument "extra"`,
		},
		{"the removed --key flag", func(_ *testing.T, a *signArgs) { a.extra = []string{"--key", "x"} }, "-key"},
		{
			"the removed --profile flag",
			func(_ *testing.T, a *signArgs) { a.extra = []string{"--profile", "operator"} },
			"-profile",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeCA(t)
			a := validSign(t)
			pubBefore, err := os.ReadFile(a.pubkey)
			if err != nil {
				t.Fatalf("read public key: %v", err)
			}
			originalPub := a.pubkey
			defaultOut := a.out
			tt.mutate(t, &a)

			err = run(t.Context(), a.args(), &bytes.Buffer{}, fake.providers())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("run error = %v, want one mentioning %q", err, tt.want)
			}
			if len(fake.refs) != 0 {
				t.Errorf("the CA was opened: %q", fake.refs)
			}
			if _, statErr := os.Stat(defaultOut); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("stat %s: %v, want it absent", defaultOut, statErr)
			}
			pubAfter, err := os.ReadFile(originalPub) //nolint:gosec // path built from t.TempDir
			if err != nil {
				t.Fatalf("read public key: %v", err)
			}
			if !bytes.Equal(pubBefore, pubAfter) {
				t.Error("the public key file was changed")
			}
		})
	}
}

// TestSignLeavesOutAsItWas: when signing fails, the output path is absent or
// holds exactly what it held, and nothing is left beside it.
func TestSignLeavesOutAsItWas(t *testing.T) {
	errDown := errors.New("provider is down")
	failures := []struct {
		name string
		// arrange makes signing fail and returns the context to run with.
		arrange func(*testing.T, *fakeCA) context.Context
		want    error
	}{
		{"the provider fails", func(t *testing.T, f *fakeCA) context.Context {
			f.err = errDown
			return t.Context()
		}, errDown},
		{"the signer fails", func(t *testing.T, f *fakeCA) context.Context {
			f.signErr = errDown
			return t.Context()
		}, errDown},
		{"the run is interrupted", func(t *testing.T, _ *fakeCA) context.Context {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			return ctx
		}, context.Canceled},
	}
	for _, failure := range failures {
		for _, existing := range []bool{false, true} {
			name := failure.name + ", no file yet"
			if existing {
				name = failure.name + ", over an existing file"
			}
			t.Run(name, func(t *testing.T) {
				fake := newFakeCA(t)
				ctx := failure.arrange(t, fake)
				a := validSign(t)
				wantFiles := []string{}
				if existing {
					if err := os.WriteFile(a.out, []byte("old"), 0o600); err != nil {
						t.Fatalf("write existing file: %v", err)
					}
					wantFiles = append(wantFiles, filepath.Base(a.out))
				}

				err := run(ctx, a.args(), &bytes.Buffer{}, fake.providers())
				if !errors.Is(err, failure.want) {
					t.Errorf("run error = %v, want %v", err, failure.want)
				}
				if err == nil || !strings.Contains(err.Error(), "fake:alias/ssh-ca") {
					t.Errorf("run error = %v, want one naming fake:alias/ssh-ca", err)
				}
				if existing {
					data, err := os.ReadFile(a.out)
					if err != nil {
						t.Fatalf("read existing file: %v", err)
					}
					if string(data) != "old" {
						t.Errorf("existing file now holds %q, want old", data)
					}
				}
				assertNoLeftovers(t, filepath.Dir(a.out), wantFiles...)
			})
		}
	}
}

// TestSignReplacesOutWithMode0600: an existing file is replaced whole and ends
// up private, whatever its mode was.
func TestSignReplacesOutWithMode0600(t *testing.T) {
	fake := newFakeCA(t)
	a := validSign(t)
	if err := os.WriteFile(a.out, []byte("old"), 0o644); err != nil { //nolint:gosec // the mode under test
		t.Fatalf("write existing file: %v", err)
	}
	if err := run(t.Context(), a.args(), &bytes.Buffer{}, fake.providers()); err != nil {
		t.Fatalf("run: %v", err)
	}
	readCert(t, a.out)
	info, err := os.Stat(a.out)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %o, want 600", got)
	}
	assertNoLeftovers(t, filepath.Dir(a.out), filepath.Base(a.out))
}

// TestSignRefusesAnUnverifiableSignature: a CA that answers with a signature
// its own public key does not verify yields no file, and the error names it.
func TestSignRefusesAnUnverifiableSignature(t *testing.T) {
	fake := newFakeCA(t)
	fake.signer = lyingSigner{advertised: newSigner(t).PublicKey(), actual: newSigner(t)}
	a := validSign(t)
	err := run(t.Context(), a.args(), &bytes.Buffer{}, fake.providers())
	if err == nil {
		t.Fatal("run succeeded; want error")
	}
	for _, want := range []string{"fake:alias/ssh-ca", "verify"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("run error = %v, want one mentioning %q", err, want)
		}
	}
	assertNoLeftovers(t, filepath.Dir(a.out))
}

// TestSignWritesThroughASymlink: a destination that is a symlink keeps being
// one, and the certificate lands where it points, as with a shell redirect.
func TestSignWritesThroughASymlink(t *testing.T) {
	tests := []struct {
		name string
		// existing is what the link's target holds beforehand; "" for a
		// link whose target does not exist yet.
		existing string
	}{
		{"to an existing file", "old"},
		{"to a file that does not exist yet", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeCA(t)
			a := validSign(t)
			target := filepath.Join(t.TempDir(), "managed-cert.pub")
			if tt.existing != "" {
				if err := os.WriteFile(target, []byte(tt.existing), 0o600); err != nil {
					t.Fatalf("write target: %v", err)
				}
			}
			if err := os.Symlink(target, a.out); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			if err := run(t.Context(), a.args(), &bytes.Buffer{}, fake.providers()); err != nil {
				t.Fatalf("run: %v", err)
			}
			readCert(t, target)
			info, err := os.Lstat(a.out)
			if err != nil {
				t.Fatalf("lstat: %v", err)
			}
			if info.Mode()&os.ModeSymlink == 0 {
				t.Errorf("--out is no longer a symlink: %v", info.Mode())
			}
			assertNoLeftovers(t, filepath.Dir(a.out), filepath.Base(a.out))
			assertNoLeftovers(t, filepath.Dir(target), filepath.Base(target))
		})
	}
}

// TestSignToADevice: a destination that is not a regular file is written to,
// not replaced.
func TestSignToADevice(t *testing.T) {
	info, err := os.Stat(os.DevNull)
	if err != nil || info.Mode().IsRegular() {
		t.Skipf("%s is not a device here", os.DevNull)
	}
	fake := newFakeCA(t)
	a := validSign(t)
	a.out = os.DevNull
	if runErr := run(t.Context(), a.args(), &bytes.Buffer{}, fake.providers()); runErr != nil {
		t.Fatalf("run: %v", runErr)
	}
	after, err := os.Stat(os.DevNull)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if after.Mode() != info.Mode() {
		t.Errorf("%s changed from %v to %v", os.DevNull, info.Mode(), after.Mode())
	}
}

func TestSignUnwritableOut(t *testing.T) {
	tests := []struct {
		name string
		// out returns the --out path inside dir and what dir must hold after.
		out func(t *testing.T, dir string) (path string, wantFiles []string)
	}{
		{"a directory that does not exist", func(_ *testing.T, dir string) (string, []string) {
			return filepath.Join(dir, "missing", "cert.pub"), nil
		}},
		{"a path that is a directory", func(t *testing.T, dir string) (string, []string) {
			path := filepath.Join(dir, "taken")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			return path, []string{"taken"}
		}},
		{"a symlink into a directory that does not exist", func(t *testing.T, dir string) (string, []string) {
			path := filepath.Join(dir, "link.pub")
			if err := os.Symlink(filepath.Join(dir, "missing", "cert.pub"), path); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			return path, []string{"link.pub"}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeCA(t)
			a := validSign(t)
			dir := t.TempDir()
			var wantFiles []string
			a.out, wantFiles = tt.out(t, dir)
			err := run(t.Context(), a.args(), &bytes.Buffer{}, fake.providers())
			if err == nil || !strings.Contains(err.Error(), "write certificate") {
				t.Errorf("run error = %v, want one mentioning write certificate", err)
			}
			assertNoLeftovers(t, dir, wantFiles...)
		})
	}
}

func TestRunUsage(t *testing.T) {
	fake := newFakeCA(t)
	for _, args := range [][]string{nil, {"bogus"}, {"--bogus"}, {""}} {
		err := run(t.Context(), args, &bytes.Buffer{}, fake.providers())
		if err == nil || !strings.Contains(err.Error(), "usage: sshca pubkey|sign|version") {
			t.Errorf("run(%q) error = %v, want the usage", args, err)
		}
	}
}

func TestHelp(t *testing.T) {
	tests := []struct {
		args []string
		want []string
	}{
		{[]string{"help"}, []string{"usage: sshca pubkey|sign|version", "--help"}},
		{[]string{"-h"}, []string{"usage: sshca pubkey|sign|version"}},
		{[]string{"--help"}, []string{"usage: sshca pubkey|sign|version"}},
		{[]string{"sign", "--help"}, []string{"usage: sshca sign", "-ca", "-extension", "-validity", "-principal"}},
		{[]string{"sign", "-h"}, []string{"usage: sshca sign"}},
		{[]string{"pubkey", "-h"}, []string{"usage: sshca pubkey", "-ca"}},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			fake := newFakeCA(t)
			var out bytes.Buffer
			if err := run(t.Context(), tt.args, &out, fake.providers()); err != nil {
				t.Fatalf("run: %v", err)
			}
			for _, want := range tt.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("help lacks %q:\n%s", want, out.String())
				}
			}
			if len(fake.refs) != 0 {
				t.Error("help opened the CA")
			}
		})
	}
}

func TestHelpWriteFails(t *testing.T) {
	errClosed := errors.New("stdout is closed")
	for _, args := range [][]string{{"help"}, {"sign", "--help"}, {"version"}} {
		if err := run(t.Context(), args, failingWriter{errClosed}, nil); !errors.Is(err, errClosed) {
			t.Errorf("run(%q) error = %v, want %v", args, err, errClosed)
		}
	}
}

func TestVersion(t *testing.T) {
	oldVersion, oldCommit, oldDate := version, commit, date
	t.Cleanup(func() { version, commit, date = oldVersion, oldCommit, oldDate })
	version, commit, date = "1.2.3", "abc1234", "2026-01-02T03:04:05Z"

	for _, arg := range []string{"version", "--version"} {
		var out bytes.Buffer
		// A nil registry proves the version path never touches a provider.
		if err := run(t.Context(), []string{arg}, &out, nil); err != nil {
			t.Fatalf("run %s: %v", arg, err)
		}
		if want := "sshca 1.2.3 (commit abc1234, built 2026-01-02T03:04:05Z)\n"; out.String() != want {
			t.Errorf("%s output = %q, want %q", arg, out.String(), want)
		}
	}
}

func TestRealMain(t *testing.T) {
	valid := validSign(t)
	valid.ca = "nope:x"
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr []string
	}{
		{"version", []string{"version"}, 0, "sshca ", nil},
		{"help", []string{"help"}, 0, "usage: sshca", nil},
		{"an unknown command", []string{"bogus"}, 1, "", []string{"sshca: ", `unknown command "bogus"`}},
		{"an unknown flag", []string{"sign", "--bogus"}, 1, "", []string{"sshca: ", "-bogus"}},
		// The real registry is consulted; the provider is never reached.
		{"an unknown provider", valid.args(), 1, "", []string{"sshca: ", `unknown provider "nope"`, "awskms"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := realMain(tt.args, &stdout, &stderr); got != tt.wantCode {
				t.Errorf("exit code = %d, want %d", got, tt.wantCode)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) || (tt.wantStdout == "" && stdout.Len() != 0) {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
			for _, want := range tt.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr = %q, want it to mention %q", stderr.String(), want)
				}
			}
			wantLines := 0
			if len(tt.wantStderr) > 0 {
				wantLines = 1
			}
			if got := strings.Count(stderr.String(), "\n"); got != wantLines {
				t.Errorf("stderr has %d lines, want %d: %q", got, wantLines, stderr.String())
			}
		})
	}
}

// TestRealMainCannotReport: when even the error cannot be written, the exit
// code still says the command failed.
func TestRealMainCannotReport(t *testing.T) {
	if got := realMain([]string{"bogus"}, io.Discard, failingWriter{errors.New("closed")}); got == 0 {
		t.Error("exit code = 0, want non-zero")
	}
}
