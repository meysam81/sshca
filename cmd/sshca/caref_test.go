package sshca

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

func TestParseCARef(t *testing.T) {
	const (
		keyARN   = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
		aliasARN = "arn:aws:kms:eu-central-1:111122223333:alias/ssh-ca"
		uuid     = "1234abcd-12ab-34cd-56ef-1234567890ab"
	)
	tests := []struct {
		in, provider, key, comment string
	}{
		{"awskms:alias/ssh-ca-operator", "awskms", "alias/ssh-ca-operator", "ssh-ca-operator"},
		{"awskms:" + keyARN, "awskms", keyARN, uuid},
		{"awskms:" + aliasARN, "awskms", aliasARN, "ssh-ca"},
		{"awskms:" + uuid, "awskms", uuid, uuid},
		{"x:a/b/", "x", "a/b/", "a/b/"},
		{"x:/", "x", "/", "/"},
		{"x:kľúč/ключ", "x", "kľúč/ключ", "ключ"},
		{"gcpkms:projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", "gcpkms",
			"projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", "1"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			ref, err := parseCARef(tt.in)
			if err != nil {
				t.Fatalf("parseCARef: %v", err)
			}
			if ref.provider != tt.provider || ref.key != tt.key {
				t.Errorf("parsed (%q, %q), want (%q, %q)", ref.provider, ref.key, tt.provider, tt.key)
			}
			if got := ref.comment(); got != tt.comment {
				t.Errorf("comment = %q, want %q", got, tt.comment)
			}
		})
	}
}

func TestParseCARefRejects(t *testing.T) {
	tests := []struct {
		name, in string
	}{
		{"empty", ""},
		{"no provider prefix", "alias/ssh-ca"},
		{"empty provider", ":alias/x"},
		{"empty key", "awskms:"},
		{"only a colon", ":"},
		{"space in the key", "awskms:alias/a b"},
		{"newline in the key", "awskms:alias/a\nssh-ed25519 AAAA evil"},
		{"tab in the key", "awskms:a\tb"},
		{"NUL in the key", "awskms:a\x00b"},
		{"space in the provider", "aws kms:alias/a"},
		{"trailing newline", "awskms:alias/a\n"},
		{"non-breaking space", "awskms:alias/a\u00a0b"},
		{"zero-width space", "awskms:alias/a\u200bb"},
		{"right-to-left override", "awskms:alias/a\u202eb"},
		{"byte order mark", "\ufeffawskms:alias/a"},
		{"invalid UTF-8", "awskms:alias/a\xffb"},
		{"escape", "awskms:alias/a\x1bb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ref, err := parseCARef(tt.in)
			if err == nil || !strings.Contains(err.Error(), "<provider>:<key reference>") {
				t.Errorf("parseCARef error = %v, want one showing <provider>:<key reference>", err)
			}
			if ref != (caRef{}) {
				t.Errorf("parseCARef returned %+v with its error", ref)
			}
		})
	}
}

func TestOpenUnknownProvider(t *testing.T) {
	called := false
	never := func(context.Context, string) (ssh.Signer, error) {
		called = true
		return nil, nil //nolint:nilnil // never reached
	}
	known := map[string]opener{"zeta": never, "awskms": never}
	// A bare ARN parses as a reference to a provider named "arn".
	ref, err := parseCARef("arn:aws:kms:eu-central-1:111122223333:key/abc")
	if err != nil {
		t.Fatalf("parseCARef: %v", err)
	}
	signer, err := ref.open(t.Context(), known)
	if err == nil {
		t.Fatal("open succeeded; want error")
	}
	for _, want := range []string{`unknown provider "arn"`, "awskms, zeta", "<provider>:<key reference>"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("open error = %v, want one mentioning %q", err, want)
		}
	}
	if signer != nil {
		t.Error("open returned a signer with its error")
	}
	if called {
		t.Error("a provider was opened")
	}
}

func TestOpenWrapsProviderError(t *testing.T) {
	errDenied := errors.New("access denied")
	known := map[string]opener{
		"fake": func(context.Context, string) (ssh.Signer, error) { return nil, errDenied },
	}
	_, err := caRef{provider: "fake", key: "alias/x"}.open(t.Context(), known)
	if !errors.Is(err, errDenied) {
		t.Errorf("open error = %v, want one wrapping %v", err, errDenied)
	}
	if err == nil || !strings.Contains(err.Error(), "fake:alias/x") {
		t.Errorf("open error = %v, want one naming fake:alias/x", err)
	}
}

// TestOpenRefusesNoSigner: a provider that reports success without a signer
// is a bug in the provider. It surfaces as an error, not as a crash.
func TestOpenRefusesNoSigner(t *testing.T) {
	known := map[string]opener{
		"fake": func(context.Context, string) (ssh.Signer, error) {
			return nil, nil //nolint:nilnil // the bug under test
		},
	}
	signer, err := caRef{provider: "fake", key: "alias/x"}.open(t.Context(), known)
	if err == nil || !strings.Contains(err.Error(), "fake:alias/x") {
		t.Errorf("open error = %v, want one naming fake:alias/x", err)
	}
	if signer != nil {
		t.Error("open returned a signer with its error")
	}
}

func TestOpenPassesTheKeyUnchanged(t *testing.T) {
	fake := newFakeCA(t)
	const key = "arn:aws:kms:eu-central-1:111122223333:alias/ssh-ca"
	signer, err := caRef{provider: "fake", key: key}.open(t.Context(), fake.providers())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if signer != fake.signer {
		t.Error("open returned a different signer than the provider's")
	}
	if len(fake.refs) != 1 || fake.refs[0] != key {
		t.Errorf("provider was given %q, want %q", fake.refs, key)
	}
}

// FuzzParseCARef: a reference either parses into the two parts it was written
// with or is refused, and what it yields can go on one line of output.
func FuzzParseCARef(f *testing.F) {
	for _, seed := range []string{
		"awskms:alias/ssh-ca-operator",
		"awskms:arn:aws:kms:eu-central-1:111122223333:key/1234abcd",
		"alias/ssh-ca", ":", "awskms:", ":x", "a:b\n", "a b:c", "x:a/b/", "x:/", "",
		"awskms:alias/a\u00a0b", "\x00:\x00", "a:b\u200bc", "a:b\xffc", "a:\u202eb",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ref, err := parseCARef(s)
		if err != nil {
			if ref != (caRef{}) {
				t.Fatalf("parseCARef(%q) returned %+v with its error", s, ref)
			}
			return
		}
		if ref.provider == "" || ref.key == "" {
			t.Fatalf("parseCARef(%q) = %+v, want both parts non-empty", s, ref)
		}
		if ref.provider+":"+ref.key != s {
			t.Fatalf("parseCARef(%q) = %+v, which does not join back to the input", s, ref)
		}
		if strings.Contains(ref.provider, ":") {
			t.Fatalf("parseCARef(%q) provider %q holds a colon", s, ref.provider)
		}
		comment := ref.comment()
		if comment == "" {
			t.Fatalf("parseCARef(%q) has an empty comment", s)
		}
		if !utf8.ValidString(s) {
			t.Fatalf("parseCARef(%q) accepted invalid UTF-8", s)
		}
		for _, r := range s {
			if r == ' ' || !unicode.IsPrint(r) {
				t.Fatalf("parseCARef(%q) accepted %U, which does not print as written", s, r)
			}
		}
	})
}
