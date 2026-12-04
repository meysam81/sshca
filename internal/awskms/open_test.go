package awskms_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/awskms"
	"github.com/meysam81/sshca/internal/cert"
)

// kmsRequest is the JSON body of the two KMS calls the signer makes.
type kmsRequest struct {
	KeyID            string `json:"KeyId"`
	Message          []byte `json:"Message"`
	MessageType      string `json:"MessageType"`
	SigningAlgorithm string `json:"SigningAlgorithm"`
}

// kmsPublicKey is the JSON body KMS answers GetPublicKey with.
type kmsPublicKey struct {
	KeyID     string `json:"KeyId"`
	PublicKey []byte `json:"PublicKey"`
	KeySpec   string `json:"KeySpec"`
	KeyUsage  string `json:"KeyUsage"`
}

// kmsSignature is the JSON body KMS answers Sign with.
type kmsSignature struct {
	KeyID            string `json:"KeyId"`
	Signature        []byte `json:"Signature"`
	SigningAlgorithm string `json:"SigningAlgorithm"`
}

// kmsFailure is the JSON body of a KMS error.
type kmsFailure struct {
	Type    string `json:"__type"`
	Message string `json:"message"`
}

// kmsCall is one request the fake endpoint received.
type kmsCall struct {
	// target is the operation: GetPublicKey or Sign.
	target string
	// accessKey is the access key id the request was signed with.
	accessKey string
	body      kmsRequest
}

// kmsEndpoint is an HTTP server that speaks enough of the KMS wire protocol
// for the signer, backed by a local key.
type kmsEndpoint struct {
	*httptest.Server
	key crypto.Signer
	// notFound makes every call fail as KMS does for an unknown key.
	notFound bool
	// signWith, when set, signs in place of key: KMS answering with another
	// key than the one it advertised.
	signWith crypto.Signer

	mu    sync.Mutex
	calls []kmsCall
	// requests counts everything that arrived, KMS call or not.
	requests atomic.Int32
}

// newKMSEndpoint serves an Ed25519 key.
func newKMSEndpoint(t *testing.T) *kmsEndpoint {
	t.Helper()
	return newKMSEndpointFor(t, types.KeySpecEccNistEdwards25519)
}

// newKMSEndpointFor serves a key of the kind spec names.
func newKMSEndpointFor(t *testing.T, spec types.KeySpec) *kmsEndpoint {
	t.Helper()
	e := &kmsEndpoint{key: newKey(t, spec)}
	e.Server = httptest.NewServer(http.HandlerFunc(e.serve))
	t.Cleanup(e.Close)
	return e
}

func (e *kmsEndpoint) serve(w http.ResponseWriter, r *http.Request) {
	e.requests.Add(1)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var body kmsRequest
	if err := json.Unmarshal(raw, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	call := kmsCall{
		target:    strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService."),
		accessKey: accessKey(r.Header.Get("Authorization")),
		body:      body,
	}
	e.mu.Lock()
	e.calls = append(e.calls, call)
	e.mu.Unlock()

	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	var answer any
	switch {
	case e.notFound:
		w.WriteHeader(http.StatusBadRequest)
		answer = kmsFailure{Type: "NotFoundException", Message: "Alias " + body.KeyID + " is not found."}
	case call.target == "GetPublicKey":
		der, err := x509.MarshalPKIXPublicKey(e.key.Public())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		answer = kmsPublicKey{
			KeyID:     body.KeyID,
			PublicKey: der,
			KeySpec:   string(keySpec(e.key)),
			KeyUsage:  string(types.KeyUsageTypeSignVerify),
		}
	case call.target == "Sign":
		key := e.key
		if e.signWith != nil {
			key = e.signWith
		}
		sig, err := kmsSign(
			key, body.Message, types.MessageType(body.MessageType), types.SigningAlgorithmSpec(body.SigningAlgorithm),
		)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			answer = kmsFailure{Type: "ValidationException", Message: err.Error()}
			break
		}
		answer = kmsSignature{KeyID: body.KeyID, Signature: sig, SigningAlgorithm: body.SigningAlgorithm}
	default:
		w.WriteHeader(http.StatusBadRequest)
		answer = kmsFailure{Type: "UnknownOperationException", Message: call.target}
	}
	if err := json.NewEncoder(w).Encode(answer); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// accessKey extracts the access key id from a SigV4 Authorization header.
func accessKey(authorization string) string {
	_, rest, _ := strings.Cut(authorization, "Credential=")
	id, _, _ := strings.Cut(rest, "/")
	return id
}

func (e *kmsEndpoint) received() []kmsCall {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]kmsCall(nil), e.calls...)
}

// awsEnv points the AWS SDK at url with static test credentials and cuts
// every other source of configuration, so no test can reach AWS or read the
// developer's own AWS files. It returns the path of the (empty) config file.
func awsEnv(t *testing.T, url string) string {
	t.Helper()
	dir := t.TempDir()
	configFile := filepath.Join(dir, "config")
	credentialsFile := filepath.Join(dir, "credentials")
	for _, path := range []string{configFile, credentialsFile} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	for name, value := range map[string]string{
		"AWS_ENDPOINT_URL":      url,
		"AWS_ENDPOINT_URL_KMS":  url,
		"AWS_REGION":            "eu-central-1",
		"AWS_DEFAULT_REGION":    "",
		"AWS_ACCESS_KEY_ID":     "envkey",
		"AWS_SECRET_ACCESS_KEY": "envsecret",
		"AWS_SESSION_TOKEN":     "",
		// Credential sources a CI runner or a container may have exported.
		"AWS_CONTAINER_CREDENTIALS_FULL_URI":     "",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN":      "",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "",
		"AWS_WEB_IDENTITY_TOKEN_FILE":            "",
		"AWS_ROLE_ARN":                           "",
		"AWS_ROLE_SESSION_NAME":                  "",
		"AWS_CA_BUNDLE":                          "",
		"AWS_PROFILE":                            "",
		"AWS_DEFAULT_PROFILE":                    "",
		"AWS_MAX_ATTEMPTS":                       "1",
		"AWS_EC2_METADATA_DISABLED":              "true",
		"AWS_CONFIG_FILE":                        configFile,
		"AWS_SHARED_CREDENTIALS_FILE":            credentialsFile,
	} {
		t.Setenv(name, value)
	}
	return configFile
}

func TestOpenSignsThroughTheSDK(t *testing.T) {
	endpoint := newKMSEndpoint(t)
	awsEnv(t, endpoint.URL)

	signer, err := awskms.Open(t.Context(), "alias/ssh-ca")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	msg := []byte("hello")
	sig, err := signer.Sign(rand.Reader, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := signer.PublicKey().Verify(msg, sig); err != nil {
		t.Errorf("Verify: %v", err)
	}

	calls := endpoint.received()
	if len(calls) != 2 || calls[0].target != "GetPublicKey" || calls[1].target != "Sign" {
		t.Fatalf("calls = %+v, want GetPublicKey then Sign", calls)
	}
	for _, call := range calls {
		if call.body.KeyID != "alias/ssh-ca" {
			t.Errorf("%s KeyId = %q, want alias/ssh-ca", call.target, call.body.KeyID)
		}
		if call.accessKey != "envkey" {
			t.Errorf("%s signed with access key %q, want envkey", call.target, call.accessKey)
		}
	}
	sign := calls[1].body
	if string(sign.Message) != "hello" {
		t.Errorf("Message = %q, want hello", sign.Message)
	}
	if sign.MessageType != "RAW" {
		t.Errorf("MessageType = %q, want RAW", sign.MessageType)
	}
	if sign.SigningAlgorithm != "ED25519_SHA_512" {
		t.Errorf("SigningAlgorithm = %q, want ED25519_SHA_512", sign.SigningAlgorithm)
	}
}

// operatorRequest is the certificate a human operator asks for.
func operatorRequest(t *testing.T) cert.Request {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	return cert.Request{
		PublicKey:  sshPub,
		Principals: []string{"operator"},
		KeyID:      "operator:alice",
		Validity:   8 * time.Hour,
		Extensions: []string{"permit-pty", "permit-port-forwarding"},
		Now:        time.Now(),
	}
}

// keyKinds are the kinds of KMS key the provider signs with, and how each
// shows up in a certificate and in the request KMS receives.
var keyKinds = []struct {
	spec        types.KeySpec
	format      string
	messageType string
}{
	{types.KeySpecEccNistEdwards25519, ssh.KeyAlgoED25519, "RAW"},
	{types.KeySpecEccNistP384, ssh.KeyAlgoECDSA384, "DIGEST"},
}

// TestOpenIssuesACertificate runs the whole path a real mint takes, short of
// AWS itself: the provider opens the key through the SDK, KMS signs the
// certificate, and the certificate verifies against the key KMS advertised.
func TestOpenIssuesACertificate(t *testing.T) {
	for _, kind := range keyKinds {
		t.Run(string(kind.spec), func(t *testing.T) {
			endpoint := newKMSEndpointFor(t, kind.spec)
			awsEnv(t, endpoint.URL)
			ca, err := ssh.NewPublicKey(endpoint.key.Public())
			if err != nil {
				t.Fatalf("CA public key: %v", err)
			}

			signer, err := awskms.Open(t.Context(), "alias/ssh-ca-operator")
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			c, err := cert.Issue(signer, operatorRequest(t))
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			if !bytes.Equal(c.SignatureKey.Marshal(), ca.Marshal()) {
				t.Error("the certificate is not signed by the KMS key")
			}
			if c.Signature.Format != kind.format {
				t.Errorf("Signature.Format = %q, want %q", c.Signature.Format, kind.format)
			}
			if got := c.Type(); got != ssh.CertAlgoED25519v01 {
				t.Errorf("certificate type = %q, want %q (the certified key is Ed25519)", got, ssh.CertAlgoED25519v01)
			}
			checker := &ssh.CertChecker{
				IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), ca.Marshal()) },
				Clock:           time.Now,
			}
			if err := checker.CheckCert("operator", c); err != nil {
				t.Errorf("CheckCert(operator): %v", err)
			}
			calls := endpoint.received()
			if len(calls) != 2 || calls[1].target != "Sign" || calls[1].body.MessageType != kind.messageType {
				t.Errorf("calls = %+v, want GetPublicKey then one %s Sign", calls, kind.messageType)
			}
			assertOpenSSHReadsTheCertificate(t, c, ca, kind.format)
		})
	}
}

// assertOpenSSHReadsTheCertificate hands the certificate to the real
// ssh-keygen. It is skipped where OpenSSH is not installed.
func assertOpenSSHReadsTheCertificate(t *testing.T, c *ssh.Certificate, ca ssh.PublicKey, format string) {
	t.Helper()
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Log("ssh-keygen not found; skipping the OpenSSH check")
		return
	}
	path := filepath.Join(t.TempDir(), "id-cert.pub")
	if werr := os.WriteFile(path, ssh.MarshalAuthorizedKey(c), 0o600); werr != nil {
		t.Fatalf("write certificate: %v", werr)
	}
	out, err := exec.CommandContext(t.Context(), bin, "-L", "-f", path).CombinedOutput() //nolint:gosec // fixed binary, test path
	if err != nil {
		t.Fatalf("ssh-keygen -L: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Type: ssh-ed25519-cert-v01@openssh.com user certificate",
		ssh.FingerprintSHA256(ca) + " (using " + format + ")",
		"permit-pty",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("ssh-keygen -L output lacks %q:\n%s", want, out)
		}
	}
}

// TestOpenRefusesAnotherKeysSignature: if KMS signs with another key than the
// one it advertised (an alias moved between the two calls), no certificate
// comes out.
func TestOpenRefusesAnotherKeysSignature(t *testing.T) {
	for _, kind := range keyKinds {
		t.Run(string(kind.spec), func(t *testing.T) {
			endpoint := newKMSEndpointFor(t, kind.spec)
			endpoint.signWith = newKey(t, kind.spec)
			awsEnv(t, endpoint.URL)

			signer, err := awskms.Open(t.Context(), "alias/ssh-ca-operator")
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			c, err := cert.Issue(signer, operatorRequest(t))
			if err == nil || !strings.Contains(err.Error(), "verify") {
				t.Errorf("Issue error = %v, want one mentioning verify", err)
			}
			if c != nil {
				t.Error("Issue returned a certificate with its error")
			}
		})
	}
}

// TestOpenLargeCertificate: a certificate whose signed part is over 4096
// bytes. KMS hashes a raw message only up to that size. A P-384 key is sent a
// digest and signs anything; an Ed25519 key must be sent the message itself,
// so KMS refuses and the error says so.
func TestOpenLargeCertificate(t *testing.T) {
	large := func(t *testing.T) cert.Request {
		t.Helper()
		r := operatorRequest(t)
		r.Principals = nil
		for i := range 200 {
			r.Principals = append(r.Principals, fmt.Sprintf("principal-%03d-with-a-long-enough-name", i))
		}
		return r
	}
	t.Run("P-384 signs it", func(t *testing.T) {
		endpoint := newKMSEndpointFor(t, types.KeySpecEccNistP384)
		awsEnv(t, endpoint.URL)
		signer, err := awskms.Open(t.Context(), "alias/x")
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		c, err := cert.Issue(signer, large(t))
		if err != nil {
			t.Fatalf("Issue: %v", err)
		}
		if len(c.ValidPrincipals) != 200 {
			t.Errorf("%d principals, want 200", len(c.ValidPrincipals))
		}
	})
	t.Run("Ed25519 is refused by KMS", func(t *testing.T) {
		endpoint := newKMSEndpoint(t)
		awsEnv(t, endpoint.URL)
		signer, err := awskms.Open(t.Context(), "alias/x")
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		c, err := cert.Issue(signer, large(t))
		if err == nil || !strings.Contains(err.Error(), "kms sign alias/x") {
			t.Errorf("Issue error = %v, want one mentioning kms sign alias/x", err)
		}
		if c != nil {
			t.Error("Issue returned a certificate with its error")
		}
	})
}

// TestOpenProfileWinsOverStaticKeys: a caller who names a profile means it,
// even with static keys left in the environment. The SDK alone prefers the
// static keys.
func TestOpenProfileWinsOverStaticKeys(t *testing.T) {
	endpoint := newKMSEndpoint(t)
	configFile := awsEnv(t, endpoint.URL)
	profile := "[profile p]\nregion = eu-central-1\n" +
		"aws_access_key_id = profilekey\naws_secret_access_key = profilesecret\n"
	if err := os.WriteFile(configFile, []byte(profile), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("AWS_PROFILE", "p")

	if _, err := awskms.Open(t.Context(), "alias/ssh-ca"); err != nil {
		t.Fatalf("Open: %v", err)
	}
	calls := endpoint.received()
	if len(calls) != 1 {
		t.Fatalf("calls = %+v, want one", calls)
	}
	if calls[0].accessKey != "profilekey" {
		t.Errorf("signed with access key %q, want profilekey", calls[0].accessKey)
	}
}

func TestOpenKeyNotFound(t *testing.T) {
	endpoint := newKMSEndpoint(t)
	endpoint.notFound = true
	awsEnv(t, endpoint.URL)

	signer, err := awskms.Open(t.Context(), "alias/missing")
	if err == nil || !strings.Contains(err.Error(), "alias/missing") {
		t.Errorf("Open error = %v, want one naming alias/missing", err)
	}
	if signer != nil {
		t.Error("Open returned a signer with its error")
	}
	if calls := endpoint.received(); len(calls) != 1 {
		t.Errorf("%d calls, want 1 (a missing key is not retried)", len(calls))
	}
}

func TestOpenNoCredentials(t *testing.T) {
	endpoint := newKMSEndpoint(t)
	awsEnv(t, endpoint.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")

	_, err := awskms.Open(t.Context(), "alias/x")
	if err == nil || !strings.Contains(err.Error(), "alias/x") {
		t.Errorf("Open error = %v, want one naming alias/x", err)
	}
	if calls := endpoint.received(); len(calls) != 0 {
		t.Errorf("%d calls reached the endpoint without credentials", len(calls))
	}
}

// TestOpenIgnoresAmbientCredentialSources: the tests' environment is sealed.
// A credential endpoint set on the machine (as on ECS, EKS or a CI runner) is
// never contacted.
func TestOpenIgnoresAmbientCredentialSources(t *testing.T) {
	tests := []struct {
		name string
		// ambient sets what a machine with its own credentials has exported;
		// url is a local stand-in for that machine's credential endpoint.
		ambient func(t *testing.T, url string)
	}{
		{"a container credential endpoint", func(t *testing.T, url string) {
			t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", url+"/creds")
		}},
		{"a web identity token", func(t *testing.T, _ string) {
			tokenFile := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tokenFile, []byte("token"), 0o600); err != nil {
				t.Fatalf("write token: %v", err)
			}
			t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", tokenFile)
			t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::111122223333:role/ambient")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var hits atomic.Int32
			ambient := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				http.Error(w, "no", http.StatusForbidden)
			}))
			t.Cleanup(ambient.Close)
			tt.ambient(t, ambient.URL)

			endpoint := newKMSEndpoint(t)
			awsEnv(t, endpoint.URL)
			t.Setenv("AWS_ACCESS_KEY_ID", "")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "")

			_, err := awskms.Open(t.Context(), "alias/x")
			if err == nil {
				t.Fatal("Open succeeded without credentials")
			}
			// A web identity token would be traded at STS, which no local
			// listener can observe: the error says where credentials were sought.
			if strings.Contains(err.Error(), "STS") {
				t.Errorf("credentials were sought at STS: %v", err)
			}
			if got := hits.Load(); got != 0 {
				t.Errorf("the ambient credential endpoint was contacted %d times", got)
			}
			if got := endpoint.requests.Load(); got != 0 {
				t.Errorf("%d requests reached the endpoint without credentials", got)
			}
		})
	}
}

func TestOpenBadProfile(t *testing.T) {
	endpoint := newKMSEndpoint(t)
	awsEnv(t, endpoint.URL)
	t.Setenv("AWS_PROFILE", "does-not-exist")

	_, err := awskms.Open(t.Context(), "alias/x")
	if err == nil || !strings.Contains(err.Error(), "load AWS config") {
		t.Errorf("Open error = %v, want one mentioning load AWS config", err)
	}
	if calls := endpoint.received(); len(calls) != 0 {
		t.Errorf("%d calls reached the endpoint with a bad profile", len(calls))
	}
}

func TestOpenCanceled(t *testing.T) {
	endpoint := newKMSEndpoint(t)
	awsEnv(t, endpoint.URL)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := awskms.Open(ctx, "alias/x"); !errors.Is(err, context.Canceled) {
		t.Errorf("Open error = %v, want context.Canceled", err)
	}
	if calls := endpoint.received(); len(calls) != 0 {
		t.Errorf("%d calls reached the endpoint after cancellation", len(calls))
	}
}
