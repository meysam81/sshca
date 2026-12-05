package awskms_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/awskms"
)

// p384Order is the order of the P-384 group: r and s of a signature are in
// [1, p384Order-1].
var p384Order = elliptic.P384().Params().N

// derSignature is the ASN.1 form KMS returns an ECDSA signature in.
type derSignature struct{ R, S *big.Int }

func mustDER(t *testing.T, r, s *big.Int) []byte {
	t.Helper()
	der, err := asn1.Marshal(derSignature{R: r, S: s})
	if err != nil {
		t.Fatalf("marshal signature: %v", err)
	}
	return der
}

func newP384Signer(t *testing.T) (ssh.Signer, *fakeKMS) {
	t.Helper()
	f := newFake(t, types.KeySpecEccNistP384)
	signer, err := awskms.New(t.Context(), f, "alias/x")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return signer, f
}

func TestNewP384(t *testing.T) {
	signer, f := newP384Signer(t)
	want, err := ssh.NewPublicKey(f.key.Public())
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	if got := signer.PublicKey().Type(); got != ssh.KeyAlgoECDSA384 {
		t.Errorf("key type = %q, want %q", got, ssh.KeyAlgoECDSA384)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), want.Marshal()) {
		t.Error("PublicKey is not the KMS key")
	}
}

func TestNewP384Rejects(t *testing.T) {
	ed25519DER := func(t *testing.T) []byte {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		return der
	}
	p521DER := func(t *testing.T) []byte {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		return der
	}
	rsaDER := func(t *testing.T) []byte {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		return der
	}
	tests := []struct {
		name string
		der  func(*testing.T) []byte
	}{
		{"an RSA key under a P-384 spec", rsaDER},
		{"a P-256 key under a P-384 spec", p256DER},
		{"a P-521 key under a P-384 spec", p521DER},
		{"an Ed25519 key under a P-384 spec", ed25519DER},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t, types.KeySpecEccNistP384)
			f.publicKey = tt.der(t)
			signer, err := awskms.New(t.Context(), f, "alias/x")
			if err == nil {
				t.Fatal("New succeeded; want error")
			}
			for _, want := range []string{"alias/x", "P-384"} {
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

// TestNewRejectsOtherKeySpecs: the supported kinds are named in the error.
func TestNewRejectsOtherKeySpecs(t *testing.T) {
	for _, spec := range []types.KeySpec{
		types.KeySpecEccNistP256, types.KeySpecEccNistP521, types.KeySpecRsa2048, types.KeySpecRsa4096,
		types.KeySpecEccSecgP256k1, types.KeySpecMlDsa44, "",
	} {
		t.Run(string(spec), func(t *testing.T) {
			f := newFake(t, types.KeySpecEccNistEdwards25519)
			f.keySpec = spec
			_, err := awskms.New(t.Context(), f, "alias/x")
			if err == nil {
				t.Fatal("New succeeded; want error")
			}
			for _, want := range []string{"alias/x", "ECC_NIST_EDWARDS25519", "ECC_NIST_P384"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("New error = %v, want one mentioning %q", err, want)
				}
			}
		})
	}
}

// TestSignP384SendsADigest: the signer hashes with SHA-384 itself and sends
// the digest, so the size of what is signed is not bound by KMS's limit on
// raw messages.
func TestSignP384SendsADigest(t *testing.T) {
	for _, size := range []int{0, 5, kmsRawLimit, kmsRawLimit + 1, 100_000} {
		signer, f := newP384Signer(t)
		msg := bytes.Repeat([]byte("m"), size)
		sig, err := signer.Sign(rand.Reader, msg)
		if err != nil {
			t.Fatalf("Sign(%d bytes): %v", size, err)
		}
		in := f.lastSign
		if in == nil {
			t.Fatal("KMS Sign was not called")
		}
		if in.KeyId == nil || *in.KeyId != "alias/x" {
			t.Errorf("KeyId = %v, want alias/x", in.KeyId)
		}
		if in.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha384 {
			t.Errorf("SigningAlgorithm = %v, want ECDSA_SHA_384", in.SigningAlgorithm)
		}
		if in.MessageType != types.MessageTypeDigest {
			t.Errorf("MessageType = %v, want DIGEST", in.MessageType)
		}
		if want := sha512.Sum384(msg); !bytes.Equal(in.Message, want[:]) {
			t.Errorf("Message = %x, want the SHA-384 digest %x", in.Message, want)
		}
		if sig.Format != ssh.KeyAlgoECDSA384 {
			t.Errorf("Format = %q, want %q", sig.Format, ssh.KeyAlgoECDSA384)
		}
		if err := signer.PublicKey().Verify(msg, sig); err != nil {
			t.Errorf("Verify(%d bytes): %v", size, err)
		}
	}
}

// TestSignP384ManySignaturesVerify: r and s vary in length from one signature
// to the next (leading zeros, a set high bit); every one must convert.
func TestSignP384ManySignaturesVerify(t *testing.T) {
	signer, _ := newP384Signer(t)
	for i := range 300 {
		msg := []byte{byte(i), byte(i >> 8)}
		sig, err := signer.Sign(rand.Reader, msg)
		if err != nil {
			t.Fatalf("Sign %d: %v", i, err)
		}
		if err := signer.PublicKey().Verify(msg, sig); err != nil {
			t.Fatalf("Verify %d: %v", i, err)
		}
	}
}

// TestSignP384EncodesTheSignatureForSSH pins the conversion from KMS's DER
// form to SSH's: two mpints, r then s, each with a leading zero byte when its
// high bit is set.
func TestSignP384EncodesTheSignatureForSSH(t *testing.T) {
	highBit := new(big.Int).Lsh(big.NewInt(1), 383) // 48 bytes, top bit set
	tests := []struct {
		name string
		r, s *big.Int
		want string // hex of the SSH signature blob
	}{
		{"small values", big.NewInt(1), big.NewInt(2), "00000001" + "01" + "00000001" + "02"},
		{
			"the largest valid values",
			new(big.Int).Sub(p384Order, big.NewInt(1)), new(big.Int).Sub(p384Order, big.NewInt(1)),
			strings.Repeat("00000031"+"00"+hex.EncodeToString(new(big.Int).Sub(p384Order, big.NewInt(1)).Bytes()), 2),
		},
		{"a set high bit gets a zero byte", big.NewInt(0x80), big.NewInt(0xff), "00000002" + "0080" + "00000002" + "00ff"},
		{
			"full-width values",
			highBit, new(big.Int).Sub(highBit, big.NewInt(1)),
			"00000031" + "0080" + strings.Repeat("00", 47) + "00000030" + "7f" + strings.Repeat("ff", 47),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer, f := newP384Signer(t)
			f.signature = mustDER(t, tt.r, tt.s)
			sig, err := signer.Sign(rand.Reader, []byte("m"))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if got := hex.EncodeToString(sig.Blob); got != tt.want {
				t.Errorf("blob = %s, want %s", got, tt.want)
			}
			if sig.Format != ssh.KeyAlgoECDSA384 {
				t.Errorf("Format = %q, want %q", sig.Format, ssh.KeyAlgoECDSA384)
			}
		})
	}
}

func TestSignP384RejectsMalformed(t *testing.T) {
	valid := func(t *testing.T) []byte { return mustDER(t, big.NewInt(7), big.NewInt(9)) }
	threeIntegers := func(t *testing.T) []byte {
		t.Helper()
		der, err := asn1.Marshal([]*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3)})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return der
	}
	tests := []struct {
		name      string
		signature func(*testing.T) []byte
	}{
		{"empty", func(*testing.T) []byte { return []byte{} }},
		{"not DER", func(*testing.T) []byte { return []byte("not DER at all") }},
		{"raw r||s of 96 bytes", func(*testing.T) []byte { return bytes.Repeat([]byte{1}, 96) }},
		{"trailing bytes", func(t *testing.T) []byte { return append(valid(t), 0) }},
		{"truncated", func(t *testing.T) []byte { return valid(t)[:5] }},
		{"zero r", func(t *testing.T) []byte { return mustDER(t, big.NewInt(0), big.NewInt(9)) }},
		{"zero s", func(t *testing.T) []byte { return mustDER(t, big.NewInt(7), big.NewInt(0)) }},
		{"negative r", func(t *testing.T) []byte { return mustDER(t, big.NewInt(-7), big.NewInt(9)) }},
		{"negative s", func(t *testing.T) []byte { return mustDER(t, big.NewInt(7), big.NewInt(-9)) }},
		{"three integers", threeIntegers},
		// A valid r and s are below the order of the curve.
		{"r equal to the curve order", func(t *testing.T) []byte { return mustDER(t, p384Order, big.NewInt(9)) }},
		{"s equal to the curve order", func(t *testing.T) []byte { return mustDER(t, big.NewInt(7), p384Order) }},
		{
			"s above the curve order",
			func(t *testing.T) []byte {
				return mustDER(t, big.NewInt(7), new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 384), big.NewInt(1)))
			},
		},
		{
			"r of three megabytes",
			func(t *testing.T) []byte {
				return mustDER(t, new(big.Int).Lsh(big.NewInt(1), 8*3_000_000), big.NewInt(9))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer, f := newP384Signer(t)
			f.signature = tt.signature(t)
			sig, err := signer.Sign(rand.Reader, []byte("m"))
			if err == nil || !strings.Contains(err.Error(), "malformed") {
				t.Errorf("Sign error = %v, want one mentioning malformed", err)
			}
			if sig != nil {
				t.Error("Sign returned a signature with its error")
			}
		})
	}
}

func TestSignWithAlgorithmP384(t *testing.T) {
	signer, f := newP384Signer(t)
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		t.Fatal("signer does not implement ssh.AlgorithmSigner")
	}
	for _, algorithm := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512} {
		f.lastSign = nil
		_, err := as.SignWithAlgorithm(rand.Reader, []byte("m"), algorithm)
		if err == nil || !strings.Contains(err.Error(), algorithm) {
			t.Errorf("SignWithAlgorithm(%q) error = %v, want one naming the algorithm", algorithm, err)
		}
		if f.lastSign != nil {
			t.Errorf("SignWithAlgorithm(%q) reached KMS", algorithm)
		}
	}
	for _, algorithm := range []string{"", ssh.KeyAlgoECDSA384} {
		sig, err := as.SignWithAlgorithm(rand.Reader, []byte("m"), algorithm)
		if err != nil {
			t.Fatalf("SignWithAlgorithm(%q): %v", algorithm, err)
		}
		if err := signer.PublicKey().Verify([]byte("m"), sig); err != nil {
			t.Errorf("SignWithAlgorithm(%q) signature does not verify: %v", algorithm, err)
		}
	}
}

// TestSignEd25519RefusesP384: an Ed25519 key never signs as ECDSA.
func TestSignEd25519RefusesP384(t *testing.T) {
	f := newFake(t, types.KeySpecEccNistEdwards25519)
	signer, err := awskms.New(t.Context(), f, "alias/x")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		t.Fatal("signer does not implement ssh.AlgorithmSigner")
	}
	if _, err := as.SignWithAlgorithm(rand.Reader, []byte("m"), ssh.KeyAlgoECDSA384); err == nil {
		t.Error("an Ed25519 key signed as ecdsa-sha2-nistp384")
	}
	if f.lastSign != nil {
		t.Error("the refused request reached KMS")
	}
}
