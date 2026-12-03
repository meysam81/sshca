// Package cert issues short-lived OpenSSH user certificates.
package cert

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

// Profile selects the extensions and the maximum validity of a certificate.
type Profile string

const (
	// Operator is for a human: max 8h, permit-pty and permit-port-forwarding.
	Operator Profile = "operator"
	// CI is for automation: max 1h, permit-port-forwarding only.
	CI Profile = "ci"
)

// backdate absorbs clock skew between the signer and the SSH server.
const backdate = 5 * time.Minute

type profileSpec struct {
	maxValidity time.Duration
	extensions  []string
}

var profiles = map[Profile]profileSpec{
	Operator: {8 * time.Hour, []string{"permit-pty", "permit-port-forwarding"}},
	CI:       {time.Hour, []string{"permit-port-forwarding"}},
}

// Request describes the certificate to issue.
type Request struct {
	PublicKey  ssh.PublicKey
	Principals []string
	KeyID      string
	Validity   time.Duration
	Profile    Profile
	Now        time.Time
}

// Validate reports why r cannot be issued, without signing anything. Callers
// whose CA is remote run it before touching the CA.
func (r Request) Validate() error {
	spec, ok := profiles[r.Profile]
	switch {
	case !ok:
		return fmt.Errorf("unknown profile %q", r.Profile)
	case r.PublicKey == nil:
		return errors.New("public key is required")
	case len(r.Principals) == 0:
		return errors.New("at least one principal is required")
	case slices.Contains(r.Principals, ""):
		return errors.New("a principal must not be empty")
	case r.KeyID == "":
		return errors.New("key id is required")
	case r.Validity <= 0:
		return fmt.Errorf("validity must be positive, got %s", r.Validity)
	case r.Validity > spec.maxValidity:
		return fmt.Errorf("validity %s exceeds the %s maximum of %s", r.Validity, r.Profile, spec.maxValidity)
	}
	return nil
}

// Issue signs a user certificate for r with ca. The certificate has a random
// serial, no critical options and is valid from five minutes before r.Now.
func Issue(ca ssh.Signer, r Request) (*ssh.Certificate, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	spec := profiles[r.Profile]

	var serial [8]byte
	if _, err := rand.Read(serial[:]); err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	ext := make(map[string]string, len(spec.extensions))
	for _, e := range spec.extensions {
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
	return c, nil
}
