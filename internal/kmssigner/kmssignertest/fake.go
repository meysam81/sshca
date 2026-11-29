// Package kmssignertest provides an in-memory KMS for tests.
package kmssignertest

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// Fake implements the KMS calls the signer needs with a local Ed25519 key.
type Fake struct {
	// Key is the private key standing in for the KMS key.
	Key ed25519.PrivateKey
	// KeySpec is reported by GetPublicKey.
	KeySpec types.KeySpec
	// LastSign records the most recent Sign input.
	LastSign *kms.SignInput
}

// Sign signs the message with Key and records the input.
func (f *Fake) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	f.LastSign = in
	return &kms.SignOutput{Signature: ed25519.Sign(f.Key, in.Message)}, nil
}

// GetPublicKey returns the PKIX DER public key and the configured KeySpec.
func (f *Fake) GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	der, err := x509.MarshalPKIXPublicKey(f.Key.Public())
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	return &kms.GetPublicKeyOutput{PublicKey: der, KeySpec: f.KeySpec}, nil
}
