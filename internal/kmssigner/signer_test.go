package kmssigner_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/kmssigner"
	"github.com/meysam81/sshca/internal/kmssigner/kmssignertest"
)

func newFake(t *testing.T, spec types.KeySpec) *kmssignertest.Fake {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return &kmssignertest.Fake{Key: priv, KeySpec: spec}
}

func TestNewRejectsNonEd25519(t *testing.T) {
	f := newFake(t, types.KeySpecEccNistP256)
	if _, err := kmssigner.New(t.Context(), f, "alias/x"); err == nil {
		t.Fatal("New succeeded for a P-256 key; want error")
	}
}

func TestSignUsesRawEd25519(t *testing.T) {
	f := newFake(t, types.KeySpecEccNistEdwards25519)
	signer, err := kmssigner.New(t.Context(), f, "alias/x")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	msg := []byte("hello")
	sig, err := signer.Sign(rand.Reader, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	in := f.LastSign
	if in == nil {
		t.Fatal("KMS Sign was not called")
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

func TestSignWithAlgorithmRejectsOthers(t *testing.T) {
	f := newFake(t, types.KeySpecEccNistEdwards25519)
	signer, err := kmssigner.New(t.Context(), f, "alias/x")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		t.Fatal("signer does not implement ssh.AlgorithmSigner")
	}
	if _, err := as.SignWithAlgorithm(rand.Reader, []byte("m"), ssh.KeyAlgoRSASHA256); err == nil {
		t.Error("SignWithAlgorithm accepted rsa-sha2-256; want error")
	}
	if _, err := as.SignWithAlgorithm(rand.Reader, []byte("m"), ssh.KeyAlgoED25519); err != nil {
		t.Errorf("SignWithAlgorithm(ssh-ed25519): %v", err)
	}
}
