package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// caRef names a CA key: the provider that holds it and the provider's own
// reference to it.
type caRef struct{ provider, key string }

// parseCARef splits "<provider>:<key reference>" at the first colon. The
// reference is the provider's business and passes through unchanged, so it
// may hold colons and slashes (an ARN). Whitespace and control characters are
// refused: no provider uses them, and pubkey prints part of the reference.
func parseCARef(s string) (caRef, error) {
	provider, key, found := strings.Cut(s, ":")
	if !found || provider == "" || key == "" ||
		strings.ContainsFunc(s, unicode.IsSpace) || strings.ContainsFunc(s, unicode.IsControl) {
		return caRef{}, fmt.Errorf(
			"--ca must be <provider>:<key reference> without whitespace, e.g. awskms:alias/ssh-ca, got %q", s,
		)
	}
	return caRef{provider: provider, key: key}, nil
}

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
			"unknown provider %q, known: %s", r.provider, strings.Join(slices.Sorted(maps.Keys(known)), ", "),
		)
	}
	signer, err := openKey(ctx, r.key)
	if err != nil {
		return nil, fmt.Errorf("%s:%s: %w", r.provider, r.key, err)
	}
	if signer == nil {
		return nil, fmt.Errorf("%s:%s: %w", r.provider, r.key, errors.New("the provider returned no signer"))
	}
	return signer, nil
}
