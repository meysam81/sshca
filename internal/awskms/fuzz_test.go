package awskms_test

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/awskms"
)

// FuzzSignP384Signature feeds arbitrary bytes to the signer as the signature
// KMS returned for a P-384 key. The properties: the signer never panics, and
// what it accepts is exactly a DER sequence of two positive integers, which it
// hands on as the same two numbers in SSH's form.
func FuzzSignP384Signature(f *testing.F) {
	for _, seed := range [][2]int64{{1, 2}, {0x80, 0xff}, {0, 1}, {-1, 1}} {
		der, err := asn1.Marshal(derSignature{R: big.NewInt(seed[0]), S: big.NewInt(seed[1])})
		if err != nil {
			f.Fatalf("marshal seed: %v", err)
		}
		f.Add(der)
		f.Add(append(der, 0))
	}
	f.Add([]byte{})
	f.Add([]byte("not DER at all"))
	f.Add(bytes.Repeat([]byte{1}, 96))
	for _, n := range []*big.Int{p384Order, new(big.Int).Sub(p384Order, big.NewInt(1))} {
		der, err := asn1.Marshal(derSignature{R: n, S: n})
		if err != nil {
			f.Fatalf("marshal seed: %v", err)
		}
		f.Add(der)
	}

	fake := newFake(f, types.KeySpecEccNistP384)
	f.Fuzz(func(t *testing.T, signature []byte) {
		kms := *fake
		kms.signature = signature
		if signature == nil {
			kms.signature = []byte{}
		}
		signer, err := awskms.New(t.Context(), &kms, "alias/x")
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		sig, err := signer.Sign(rand.Reader, []byte("m"))
		if err != nil {
			if sig != nil {
				t.Fatal("Sign returned a signature with its error")
			}
			return
		}
		var got derSignature
		if uerr := ssh.Unmarshal(sig.Blob, &got); uerr != nil {
			t.Fatalf("the blob is not two mpints: %v", uerr)
		}
		for _, n := range []*big.Int{got.R, got.S} {
			if n.Sign() <= 0 || n.Cmp(p384Order) >= 0 {
				t.Fatalf("accepted %v, want a number in [1, order-1]", n)
			}
		}
		// Accepted input is canonical DER: encoding the numbers again gives
		// back the very bytes KMS sent, so nothing was dropped or reread.
		want, err := asn1.Marshal(got)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if !bytes.Equal(want, signature) {
			t.Fatalf("accepted %x, which is not the DER of the numbers it yielded (%x)", signature, want)
		}
	})
}
