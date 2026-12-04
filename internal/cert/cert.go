// Package cert issues short-lived OpenSSH user certificates.
package cert

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// backdate absorbs clock skew between the signer and the SSH server.
const backdate = 5 * time.Minute

// definedExtensions are the extensions OpenSSH defines (ssh-keygen(1)), sorted.
// sshd ignores a name it does not know, so a typo would grant nothing and say
// nothing.
var definedExtensions = []string{
	"no-touch-required",
	"permit-X11-forwarding",
	"permit-agent-forwarding",
	"permit-port-forwarding",
	"permit-pty",
	"permit-user-rc",
}

// vendorExtension matches an extension defined outside OpenSSH: name@domain.
var vendorExtension = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*$`)

// Request describes the certificate to issue.
type Request struct {
	PublicKey  ssh.PublicKey
	Principals []string
	KeyID      string
	Validity   time.Duration
	// Extensions are the permissions the certificate grants. None by default:
	// a certificate without permit-pty cannot open a terminal.
	Extensions []string
	Now        time.Time
}

// Validate reports why r cannot be issued, without signing anything. Callers
// whose CA is remote run it before touching the CA.
func (r Request) Validate() error {
	if r.PublicKey == nil {
		return errors.New("public key is required")
	}
	if _, ok := r.PublicKey.(*ssh.Certificate); ok {
		return errors.New("public key is a certificate, want a plain public key")
	}
	if len(r.Principals) == 0 {
		return errors.New("at least one principal is required")
	}
	for _, p := range r.Principals {
		if err := validatePrincipal(p); err != nil {
			return err
		}
	}
	switch {
	case r.KeyID == "":
		return errors.New("key id is required")
	case unprintable(r.KeyID):
		return fmt.Errorf("key id %q must be text that prints as written, without control characters", r.KeyID)
	case r.Validity < time.Second:
		return fmt.Errorf("validity must be at least 1s, got %s", r.Validity)
	case r.Now.IsZero():
		return errors.New("signing time is not set")
	}
	for _, e := range r.Extensions {
		if !validExtension(e) {
			return fmt.Errorf(
				"unknown extension %q, want one of %s, or a vendor extension name@domain",
				e, strings.Join(definedExtensions, ", "),
			)
		}
	}
	return nil
}

// validatePrincipal refuses a principal no login can match.
func validatePrincipal(p string) error {
	switch {
	case p == "":
		return errors.New("a principal must not be empty")
	case strings.Contains(p, ","):
		return fmt.Errorf("principal %q contains a comma, give each principal separately", p)
	case unprintable(p), strings.Contains(p, " "):
		return fmt.Errorf("principal %q must be text that prints as written, without whitespace", p)
	}
	return nil
}

// unprintable reports whether s holds anything a terminal or a log would not
// show as written: invalid UTF-8, control characters, invisible ones (a
// zero-width space, a direction override), or whitespace other than a space.
func unprintable(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

func validExtension(name string) bool {
	return slices.Contains(definedExtensions, name) || vendorExtension.MatchString(name)
}

// Issue signs a user certificate for r with ca. The certificate has a random
// serial, no critical options and is valid from five minutes before r.Now. It
// is returned only if it verifies against the public key ca advertises.
func Issue(ca ssh.Signer, r Request) (*ssh.Certificate, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}

	var serial [8]byte
	// Read cannot fail: it aborts the program when the system has no randomness.
	rand.Read(serial[:])
	ext := make(map[string]string, len(r.Extensions))
	for _, e := range r.Extensions {
		ext[e] = ""
	}
	c := &ssh.Certificate{
		Key:             r.PublicKey,
		Serial:          binary.BigEndian.Uint64(serial[:]),
		CertType:        ssh.UserCert,
		KeyId:           r.KeyID,
		ValidPrincipals: r.Principals,
		ValidAfter:      uint64(r.Now.Add(-backdate).Unix()),  //nolint:gosec // post-1970 timestamps are positive
		ValidBefore:     uint64(r.Now.Add(r.Validity).Unix()), //nolint:gosec // post-1970 timestamps are positive
		Permissions:     ssh.Permissions{Extensions: ext},
	}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		return nil, fmt.Errorf("sign certificate: %w", err)
	}
	checker := ssh.CertChecker{Clock: func() time.Time { return r.Now }}
	if err := checker.CheckCert(r.Principals[0], c); err != nil {
		return nil, fmt.Errorf("verify certificate: %w", err)
	}
	return c, nil
}
