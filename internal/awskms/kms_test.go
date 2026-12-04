package awskms_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// kmsRawLimit is the largest message KMS hashes itself. Anything longer must
// arrive as a digest.
const kmsRawLimit = 4096

// errKMSValidation stands for KMS's ValidationException.
var errKMSValidation = errors.New("ValidationException")

// newKey generates a key of the kind KMS holds for spec: P-384 for
// ECC_NIST_P384, Ed25519 for anything else.
func newKey(t testing.TB, spec types.KeySpec) crypto.Signer {
	t.Helper()
	if spec == types.KeySpecEccNistP384 {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("generate P-384 key: %v", err)
		}
		return key
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return key
}

// keySpec is the KMS key spec of a key newKey made.
func keySpec(key crypto.Signer) types.KeySpec {
	if _, ok := key.(*ecdsa.PrivateKey); ok {
		return types.KeySpecEccNistP384
	}
	return types.KeySpecEccNistEdwards25519
}

// kmsSign signs the way KMS does for the key types the signer supports, and
// refuses what KMS refuses: an algorithm that does not fit the key, a raw
// message over the limit, a digest of the wrong length.
func kmsSign(key crypto.Signer, message []byte, messageType types.MessageType, algorithm types.SigningAlgorithmSpec) ([]byte, error) {
	if messageType == types.MessageTypeRaw && len(message) > kmsRawLimit {
		return nil, fmt.Errorf("%w: a raw message of %d bytes is over %d", errKMSValidation, len(message), kmsRawLimit)
	}
	switch k := key.(type) {
	case ed25519.PrivateKey:
		if algorithm != types.SigningAlgorithmSpecEd25519Sha512 || messageType != types.MessageTypeRaw {
			return nil, fmt.Errorf("%w: %s with %s does not fit an Ed25519 key", errKMSValidation, algorithm, messageType)
		}
		return ed25519.Sign(k, message), nil
	case *ecdsa.PrivateKey:
		if algorithm != types.SigningAlgorithmSpecEcdsaSha384 {
			return nil, fmt.Errorf("%w: %s does not fit a P-384 key", errKMSValidation, algorithm)
		}
		digest := message
		switch messageType {
		case types.MessageTypeRaw:
			sum := sha512.Sum384(message)
			digest = sum[:]
		case types.MessageTypeDigest:
			if len(message) != sha512.Size384 {
				return nil, fmt.Errorf("%w: a digest of %d bytes is not SHA-384", errKMSValidation, len(message))
			}
		default:
			return nil, fmt.Errorf("%w: message type %s", errKMSValidation, messageType)
		}
		return ecdsa.SignASN1(rand.Reader, k, digest)
	default:
		return nil, fmt.Errorf("%w: unsupported key %T", errKMSValidation, key)
	}
}
