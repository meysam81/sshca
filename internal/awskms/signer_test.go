package awskms_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/awskms"
)

var errKMS = errors.New("kms is down")

// fakeKMS implements the KMS calls the signer needs with a local key. Its
// fields can be changed between calls to make KMS misbehave.
type fakeKMS struct {
	key crypto.Signer
	// keySpec and publicKey (PKIX DER) are what GetPublicKey reports.
	keySpec   types.KeySpec
	publicKey []byte
	// signature, when set, replaces the real signature.
	signature []byte
	// err, when set, fails both calls.
	err error
	// lastSign records the most recent Sign input.
	lastSign *kms.SignInput
}

// newFake is a KMS holding one key of the kind spec names.
func newFake(t testing.TB, spec types.KeySpec) *fakeKMS {
	t.Helper()
	priv := newKey(t, spec)
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return &fakeKMS{key: priv, keySpec: spec, publicKey: der}
}

func (f *fakeKMS) Sign(ctx context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.err != nil {
		return nil, f.err
	}
	f.lastSign = in
	if f.signature != nil {
		return &kms.SignOutput{Signature: f.signature}, nil
	}
	sig, err := kmsSign(f.key, in.Message, in.MessageType, in.SigningAlgorithm)
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{Signature: sig}, nil
}

func (f *fakeKMS) GetPublicKey(
	ctx context.Context, _ *kms.GetPublicKeyInput, _ ...func(*kms.Options),
) (*kms.GetPublicKeyOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.err != nil {
		return nil, f.err
	}
	return &kms.GetPublicKeyOutput{PublicKey: f.publicKey, KeySpec: f.keySpec}, nil
}

// p256DER is the PKIX encoding of a fresh P-256 public key.
func p256DER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal P-256 key: %v", err)
	}
	return der
}

func TestNewRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, *fakeKMS)
		want   []string
	}{
		{
			"a P-256 key spec",
			func(_ *testing.T, f *fakeKMS) { f.keySpec = types.KeySpecEccNistP256 },
			[]string{"alias/x", "ECC_NIST_P256", "ECC_NIST_EDWARDS25519", "ECC_NIST_P384"},
		},
		{
			"KMS fails",
			func(_ *testing.T, f *fakeKMS) { f.err = errKMS },
			[]string{"alias/x", errKMS.Error()},
		},
		{
			"a public key that is not DER",
			func(_ *testing.T, f *fakeKMS) { f.publicKey = []byte("not DER") },
			[]string{"alias/x", "parse public key"},
		},
		{
			"an Ed25519 spec over a P-256 key",
			func(t *testing.T, f *fakeKMS) { f.publicKey = p256DER(t) },
			[]string{"alias/x", "want ed25519.PublicKey"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t, types.KeySpecEccNistEdwards25519)
			tt.mutate(t, f)
			signer, err := awskms.New(t.Context(), f, "alias/x")
			if err == nil {
				t.Fatal("New succeeded; want error")
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("New error = %v, want one mentioning %q", err, want)
				}
			}
			if signer != nil {
				t.Error("New returned a signer with its error")
			}
		})
	}
}

func TestNewWrapsTheKMSError(t *testing.T) {
	f := newFake(t, types.KeySpecEccNistEdwards25519)
	f.err = errKMS
	if _, err := awskms.New(t.Context(), f, "alias/x"); !errors.Is(err, errKMS) {
		t.Errorf("New error = %v, want one wrapping %v", err, errKMS)
	}
}

func TestSignUsesRawEd25519(t *testing.T) {
	f := newFake(t, types.KeySpecEccNistEdwards25519)
	signer, err := awskms.New(t.Context(), f, "alias/x")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	want, err := ssh.NewPublicKey(f.key.Public())
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), want.Marshal()) {
		t.Error("PublicKey is not the KMS key")
	}
	msg := []byte("hello")
	sig, err := signer.Sign(rand.Reader, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	in := f.lastSign
	if in == nil {
		t.Fatal("KMS Sign was not called")
	}
	if in.KeyId == nil || *in.KeyId != "alias/x" {
		t.Errorf("KeyId = %v, want alias/x", in.KeyId)
	}
	if in.SigningAlgorithm != types.SigningAlgorithmSpecEd25519Sha512 {
		t.Errorf("SigningAlgorithm = %v, want ED25519_SHA_512", in.SigningAlgorithm)
	}
	if in.MessageType != types.MessageTypeRaw {
		t.Errorf("MessageType = %v, want RAW", in.MessageType)
	}
	if !bytes.Equal(in.Message, msg) {
		t.Errorf("Message = %q, want %q", in.Message, msg)
	}
	if sig.Format != ssh.KeyAlgoED25519 {
		t.Errorf("Format = %q, want %q", sig.Format, ssh.KeyAlgoED25519)
	}
	if err := signer.PublicKey().Verify(msg, sig); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func TestSignFails(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fakeKMS)
		want   string
	}{
		{"KMS fails", func(f *fakeKMS) { f.err = errKMS }, "alias/x"},
		{"a short signature", func(f *fakeKMS) { f.signature = make([]byte, 10) }, "malformed"},
		{"an empty signature", func(f *fakeKMS) { f.signature = []byte{} }, "malformed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t, types.KeySpecEccNistEdwards25519)
			signer, err := awskms.New(t.Context(), f, "alias/x")
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			tt.mutate(f)
			sig, err := signer.Sign(rand.Reader, []byte("m"))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Sign error = %v, want one mentioning %q", err, tt.want)
			}
			if sig != nil {
				t.Error("Sign returned a signature with its error")
			}
		})
	}
}

func TestSignWrapsTheKMSError(t *testing.T) {
	f := newFake(t, types.KeySpecEccNistEdwards25519)
	signer, err := awskms.New(t.Context(), f, "alias/x")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.err = errKMS
	if _, err := signer.Sign(rand.Reader, []byte("m")); !errors.Is(err, errKMS) {
		t.Errorf("Sign error = %v, want one wrapping %v", err, errKMS)
	}
}

// TestSignStopsWhenCanceled: the context given to New bounds every later
// call, so an interrupt between opening the key and signing is honored.
func TestSignStopsWhenCanceled(t *testing.T) {
	f := newFake(t, types.KeySpecEccNistEdwards25519)
	ctx, cancel := context.WithCancel(t.Context())
	signer, err := awskms.New(ctx, f, "alias/x")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cancel()
	if _, err := signer.Sign(rand.Reader, []byte("m")); !errors.Is(err, context.Canceled) {
		t.Errorf("Sign error = %v, want context.Canceled", err)
	}
	if f.lastSign != nil {
		t.Error("KMS signed after the context was canceled")
	}
}

func TestSignWithAlgorithm(t *testing.T) {
	f := newFake(t, types.KeySpecEccNistEdwards25519)
	signer, err := awskms.New(t.Context(), f, "alias/x")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		t.Fatal("signer does not implement ssh.AlgorithmSigner")
	}
	for _, algorithm := range []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoECDSA256, "nonsense"} {
		f.lastSign = nil
		_, err := as.SignWithAlgorithm(rand.Reader, []byte("m"), algorithm)
		if err == nil || !strings.Contains(err.Error(), algorithm) {
			t.Errorf("SignWithAlgorithm(%q) error = %v, want one naming the algorithm", algorithm, err)
		}
		if f.lastSign != nil {
			t.Errorf("SignWithAlgorithm(%q) reached KMS", algorithm)
		}
	}
	for _, algorithm := range []string{"", ssh.KeyAlgoED25519} {
		sig, err := as.SignWithAlgorithm(rand.Reader, []byte("m"), algorithm)
		if err != nil {
			t.Fatalf("SignWithAlgorithm(%q): %v", algorithm, err)
		}
		if err := signer.PublicKey().Verify([]byte("m"), sig); err != nil {
			t.Errorf("SignWithAlgorithm(%q) signature does not verify: %v", algorithm, err)
		}
	}
}
