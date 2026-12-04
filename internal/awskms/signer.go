// Package awskms signs with an Ed25519 or ECDSA P-384 key held in AWS KMS.
package awskms

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ssh"
)

// API is the subset of the KMS client the signer uses.
type API interface {
	Sign(ctx context.Context, in *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error)
	GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
}

// signer implements ssh.AlgorithmSigner on top of KMS.
type signer struct {
	// ctx bounds every KMS call; ssh.Signer methods take no context.
	ctx   context.Context
	api   API
	keyID string
	// pub is the KMS key. Its type, ssh-ed25519 or ecdsa-sha2-nistp384, is
	// also the one signature algorithm the key signs with.
	pub ssh.PublicKey
}

// New fetches the public key of keyID once and fails unless the key is
// ECC_NIST_EDWARDS25519 or ECC_NIST_P384.
func New(ctx context.Context, api API, keyID string) (ssh.Signer, error) {
	out, err := api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &keyID})
	if err != nil {
		return nil, fmt.Errorf("get public key %s: %w", keyID, err)
	}
	if out.KeySpec != types.KeySpecEccNistEdwards25519 && out.KeySpec != types.KeySpecEccNistP384 {
		return nil, fmt.Errorf(
			"key %s has spec %q, want %s or %s",
			keyID, out.KeySpec, types.KeySpecEccNistEdwards25519, types.KeySpecEccNistP384,
		)
	}
	parsed, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse public key %s: %w", keyID, err)
	}
	// The key must be what its spec says: the spec picks how KMS is asked to
	// sign, the key picks how the signature is read.
	switch key := parsed.(type) {
	case ed25519.PublicKey:
		if out.KeySpec != types.KeySpecEccNistEdwards25519 {
			return nil, fmt.Errorf("key %s is %T, want a P-384 *ecdsa.PublicKey", keyID, parsed)
		}
	case *ecdsa.PublicKey:
		if out.KeySpec != types.KeySpecEccNistP384 {
			return nil, fmt.Errorf("key %s is %T, want ed25519.PublicKey", keyID, parsed)
		}
		if key.Curve != elliptic.P384() {
			return nil, fmt.Errorf("key %s is on %s, want P-384", keyID, key.Curve.Params().Name)
		}
	default:
		return nil, fmt.Errorf("key %s is %T, want ed25519.PublicKey or a P-384 *ecdsa.PublicKey", keyID, parsed)
	}
	pub, err := ssh.NewPublicKey(parsed)
	if err != nil {
		return nil, fmt.Errorf("convert public key %s: %w", keyID, err)
	}
	return &signer{ctx: ctx, api: api, keyID: keyID, pub: pub}, nil
}

// PublicKey returns the CA public key.
func (s *signer) PublicKey() ssh.PublicKey { return s.pub }

// Sign signs data with the KMS key.
func (s *signer) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(rand, data, "")
}

// SignWithAlgorithm signs data. The only algorithm accepted is the key's own
// (or "" for it): ssh-ed25519 or ecdsa-sha2-nistp384. The randomness source is
// unused: KMS does the signing.
func (s *signer) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	format := s.pub.Type()
	if algorithm != "" && algorithm != format {
		return nil, fmt.Errorf("unsupported algorithm %q, want %q", algorithm, format)
	}
	in := &kms.SignInput{KeyId: &s.keyID}
	if format == ssh.KeyAlgoECDSA384 {
		// ECDSA signs a hash, so the hash is taken here and KMS gets the
		// digest: its limit on a raw message (4096 bytes) does not apply.
		digest := sha512.Sum384(data)
		in.Message = digest[:]
		in.MessageType = types.MessageTypeDigest
		in.SigningAlgorithm = types.SigningAlgorithmSpecEcdsaSha384
	} else {
		// Ed25519 signs the message itself; KMS accepts up to 4096 bytes.
		in.Message = data
		in.MessageType = types.MessageTypeRaw
		in.SigningAlgorithm = types.SigningAlgorithmSpecEd25519Sha512
	}
	out, err := s.api.Sign(s.ctx, in)
	if err != nil {
		return nil, fmt.Errorf("kms sign %s: %w", s.keyID, err)
	}
	blob := out.Signature
	if format == ssh.KeyAlgoECDSA384 {
		if blob, err = sshECDSABlob(out.Signature); err != nil {
			return nil, err
		}
	} else if len(blob) != ed25519.SignatureSize {
		return nil, errors.New("kms returned a malformed ed25519 signature")
	}
	return &ssh.Signature{Format: format, Blob: blob}, nil
}

// ecdsaSignature is an ECDSA signature the way SSH carries it: two mpints.
type ecdsaSignature struct{ R, S *big.Int }

// sshECDSABlob converts the signature KMS returns, an ASN.1 DER sequence of
// exactly two positive integers, into the form SSH carries. Whether the
// numbers are a valid signature is for the verifier.
func sshECDSABlob(der []byte) ([]byte, error) {
	var (
		sig   = ecdsaSignature{R: new(big.Int), S: new(big.Int)}
		input = cryptobyte.String(der)
		inner cryptobyte.String
	)
	if !input.ReadASN1(&inner, asn1.SEQUENCE) || !input.Empty() ||
		!inner.ReadASN1Integer(sig.R) || !inner.ReadASN1Integer(sig.S) || !inner.Empty() ||
		sig.R.Sign() <= 0 || sig.S.Sign() <= 0 {
		return nil, errors.New("kms returned a malformed ecdsa signature")
	}
	return ssh.Marshal(sig), nil
}
