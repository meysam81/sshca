package sshca

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// caRef names a CA key: the provider that holds it and the provider's own
// reference to it.
type caRef struct{ provider, key string }

// caForm is how --ca is written, for error messages.
const caForm = "<provider>:<key reference>, e.g. awskms:alias/ssh-ca"

// parseCARef splits "<provider>:<key reference>" at the first colon. The
// reference is the provider's business and passes through unchanged, so it
// may hold colons and slashes (an ARN). Whitespace and anything that does not
// print as written are refused: no provider uses them, and pubkey prints part
// of the reference.
func parseCARef(s string) (caRef, error) {
	provider, key, found := strings.Cut(s, ":")
	if !found || provider == "" || key == "" || !utf8.ValidString(s) ||
		strings.ContainsFunc(s, func(r rune) bool { return r == ' ' || !unicode.IsPrint(r) }) {
		return caRef{}, fmt.Errorf("--ca must be %s, without whitespace, got %q", caForm, s)
	}
	return caRef{provider: provider, key: key}, nil
}

// String is the reference as it was written.
func (r caRef) String() string { return r.provider + ":" + r.key }

// comment is a short name for the key, used to label its public key: the last
// "/"-separated segment of the reference, or all of it when there is none.
func (r caRef) comment() string {
	if i := strings.LastIndex(r.key, "/"); i >= 0 && i < len(r.key)-1 {
		return r.key[i+1:]
	}
	return r.key
}

// open asks the provider r names, among known, for the key's signer.
func (r caRef) open(ctx context.Context, known map[string]opener) (ssh.Signer, error) {
	openKey, ok := known[r.provider]
	if !ok {
		return nil, fmt.Errorf(
			"unknown provider %q, known: %s; --ca is %s",
			r.provider, strings.Join(slices.Sorted(maps.Keys(known)), ", "), caForm,
		)
	}
	signer, err := openKey(ctx, r.key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r, err)
	}
	if signer == nil {
		return nil, fmt.Errorf("%s: %w", r, errors.New("the provider returned no signer"))
	}
	return signer, nil
}
