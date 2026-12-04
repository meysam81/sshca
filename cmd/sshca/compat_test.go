package main

import (
	"bytes"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// compatKeyID has the shape of the key id a caller's automation passes.
const compatKeyID = "operator:meysam:2026-12-04T05:10:53Z"

// assertOperatorCert pins the certificate the first users of sshca have been
// minting: an 8-hour user certificate for the principal "operator" that grants
// a terminal and port forwarding. A refactor may change how the tests below
// invoke the command. It must not change what this function asserts.
func assertOperatorCert(t *testing.T, path string, ca ssh.PublicKey, keyID string, signedAt time.Time) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat certificate: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %o, want 600", got)
	}
	data, err := os.ReadFile(path) //nolint:gosec // path built from t.TempDir
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	if bytes.Count(data, []byte("\n")) != 1 || !bytes.HasSuffix(data, []byte("\n")) {
		t.Errorf("certificate file is not one line ending in a newline: %q", data)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	c, ok := parsed.(*ssh.Certificate)
	if !ok {
		t.Fatalf("parsed %T, want *ssh.Certificate", parsed)
	}

	if c.CertType != ssh.UserCert {
		t.Errorf("CertType = %d, want UserCert", c.CertType)
	}
	if c.KeyId != keyID {
		t.Errorf("KeyId = %q, want %q", c.KeyId, keyID)
	}
	if !slices.Equal(c.ValidPrincipals, []string{"operator"}) {
		t.Errorf("ValidPrincipals = %v, want [operator]", c.ValidPrincipals)
	}
	wantExt := map[string]string{"permit-pty": "", "permit-port-forwarding": ""}
	if !maps.Equal(c.Extensions, wantExt) {
		t.Errorf("Extensions = %v, want %v", c.Extensions, wantExt)
	}
	if len(c.CriticalOptions) != 0 {
		t.Errorf("CriticalOptions = %v, want none", c.CriticalOptions)
	}
	if got, want := c.ValidBefore-c.ValidAfter, uint64((8*time.Hour + 5*time.Minute).Seconds()); got != want {
		t.Errorf("lifetime = %ds, want %ds (8h plus the 5m backdate)", got, want)
	}
	wantAfter := uint64(signedAt.Add(-5 * time.Minute).Unix()) //nolint:gosec // test timestamps are positive
	if c.ValidAfter < wantAfter || c.ValidAfter > wantAfter+60 {
		t.Errorf("ValidAfter = %d, want %d (5m before signing) within 60s", c.ValidAfter, wantAfter)
	}
	if c.Serial == 0 {
		t.Error("Serial = 0, want a random serial")
	}
	if c.Signature.Format != ssh.KeyAlgoED25519 {
		t.Errorf("Signature.Format = %q, want %q", c.Signature.Format, ssh.KeyAlgoED25519)
	}
	if !bytes.Equal(c.SignatureKey.Marshal(), ca.Marshal()) {
		t.Error("SignatureKey is not the CA key")
	}
	checker := &ssh.CertChecker{Clock: time.Now}
	if err := checker.CheckCert("operator", c); err != nil {
		t.Errorf("CheckCert(operator): %v", err)
	}
	if err := checker.CheckCert("root", c); err == nil {
		t.Error("CheckCert(root) succeeded; want error")
	}

	assertOpenSSHReadsOperatorCert(t, path, ca, keyID)
}

// assertOpenSSHReadsOperatorCert hands the file to the real ssh-keygen, which
// is what a caller does next. It is skipped where OpenSSH is not installed.
func assertOpenSSHReadsOperatorCert(t *testing.T, path string, ca ssh.PublicKey, keyID string) {
	t.Helper()
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Log("ssh-keygen not found; skipping the OpenSSH check")
		return
	}
	out, err := exec.CommandContext(t.Context(), bin, "-L", "-f", path).CombinedOutput() //nolint:gosec // fixed binary, test path
	if err != nil {
		t.Fatalf("ssh-keygen -L: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{
		"Type: ssh-ed25519-cert-v01@openssh.com user certificate",
		"Signing CA: ED25519 " + ssh.FingerprintSHA256(ca),
		`Key ID: "` + keyID + `"`,
		"Critical Options: (none)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("ssh-keygen -L output lacks %q:\n%s", want, text)
		}
	}
	if got := keygenList(text, "Principals:"); !slices.Equal(got, []string{"operator"}) {
		t.Errorf("ssh-keygen principals = %v, want [operator]", got)
	}
	wantExt := []string{"permit-port-forwarding", "permit-pty"}
	if got := keygenList(text, "Extensions:"); !slices.Equal(got, wantExt) {
		t.Errorf("ssh-keygen extensions = %v, want %v", got, wantExt)
	}
}

// keygenList returns the indented entries ssh-keygen -L prints under header.
func keygenList(text, header string) []string {
	var (
		items  []string
		inside bool
	)
	for line := range strings.SplitSeq(text, "\n") {
		field := strings.TrimSpace(line)
		switch {
		case field == header:
			inside = true
		case inside && field != "" && !strings.Contains(field, ":"):
			items = append(items, field)
		case inside:
			return items
		}
	}
	return items
}

// writeOperatorPub writes a fresh public key as dg-operator.pub and returns
// its path.
func writeOperatorPub(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dg-operator.pub")
	if err := os.Rename(writePub(t), path); err != nil {
		t.Fatalf("place public key: %v", err)
	}
	return path
}

func TestCompatOperatorCert(t *testing.T) {
	tests := []struct {
		name string
		// out returns the --out argument ("" to omit it) and the path the
		// certificate must land at.
		out func(pubPath string) (flag, want string)
	}{
		{"explicit out", func(pubPath string) (string, string) {
			p := filepath.Join(filepath.Dir(pubPath), "dg-operator-cert.pub.new")
			return p, p
		}},
		{"default out", func(pubPath string) (string, string) {
			return "", filepath.Join(filepath.Dir(pubPath), "dg-operator-cert.pub")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t)
			ca, err := ssh.NewPublicKey(f.Key.Public())
			if err != nil {
				t.Fatalf("CA public key: %v", err)
			}
			pubPath := writeOperatorPub(t)
			outFlag, want := tt.out(pubPath)
			args := []string{
				"sign", "--key", "alias/ssh-ca-operator", "--pubkey", pubPath,
				"--principal", "operator", "--validity", "8h", "--key-id", compatKeyID,
				"--extension", "permit-pty", "--extension", "permit-port-forwarding",
			}
			if outFlag != "" {
				args = append(args, "--out", outFlag)
			}
			signedAt := time.Now()
			if err := run(t.Context(), args, &bytes.Buffer{}, f); err != nil {
				t.Fatalf("run: %v", err)
			}
			assertOperatorCert(t, want, ca, compatKeyID, signedAt)
		})
	}
}

func TestCompatPubkeyLine(t *testing.T) {
	f := newFake(t)
	ca, err := ssh.NewPublicKey(f.Key.Public())
	if err != nil {
		t.Fatalf("CA public key: %v", err)
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"pubkey", "--key", "alias/ssh-ca-operator"}, &out, f); err != nil {
		t.Fatalf("run: %v", err)
	}
	want := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(ca)), "\n") + " ssh-ca-operator\n"
	if out.String() != want {
		t.Errorf("pubkey line = %q, want %q", out.String(), want)
	}
	if !strings.HasPrefix(out.String(), "ssh-ed25519 ") {
		t.Errorf("pubkey line %q does not start with the key type", out.String())
	}
}
