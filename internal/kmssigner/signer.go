// Package kmssigner adapts an AWS KMS Ed25519 key to ssh.Signer.
package kmssigner

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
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
	pub   ssh.PublicKey
}

// New fetches the public key of keyID once and fails unless the key is
// ECC_NIST_EDWARDS25519.
func New(ctx context.Context, api API, keyID string) (ssh.Signer, error) {
	out, err := api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &keyID})
	if err != nil {
		return nil, fmt.Errorf("get public key %s: %w", keyID, err)
	}
	if out.KeySpec != types.KeySpecEccNistEdwards25519 {
		return nil, fmt.Errorf("key %s has spec %s, want %s", keyID, out.KeySpec, types.KeySpecEccNistEdwards25519)
	}
	parsed, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse public key %s: %w", keyID, err)
	}
	edPub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key %s is %T, want ed25519.PublicKey", keyID, parsed)
	}
	pub, err := ssh.NewPublicKey(edPub)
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

// SignWithAlgorithm signs data; only ssh-ed25519 (or "" for the default) is
// accepted. The randomness source is unused: KMS signs deterministically.
func (s *signer) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if algorithm != "" && algorithm != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("unsupported algorithm %q, want %q", algorithm, ssh.KeyAlgoED25519)
	}
	out, err := s.api.Sign(s.ctx, &kms.SignInput{
		KeyId:            &s.keyID,
		Message:          data,
		MessageType:      types.MessageTypeRaw,
		SigningAlgorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		return nil, fmt.Errorf("kms sign %s: %w", s.keyID, err)
	}
	if len(out.Signature) != ed25519.SignatureSize {
		return nil, errors.New("kms returned a malformed ed25519 signature")
	}
	return &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: out.Signature}, nil
}
