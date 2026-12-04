package awskms_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/meysam81/sshca/internal/awskms"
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
// for the signer, backed by a local Ed25519 key.
type kmsEndpoint struct {
	*httptest.Server
	key ed25519.PrivateKey
	// notFound makes every call fail as KMS does for an unknown key.
	notFound bool

	mu    sync.Mutex
	calls []kmsCall
}

func newKMSEndpoint(t *testing.T) *kmsEndpoint {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	e := &kmsEndpoint{key: priv}
	e.Server = httptest.NewServer(http.HandlerFunc(e.serve))
	t.Cleanup(e.Close)
	return e
}

func (e *kmsEndpoint) serve(w http.ResponseWriter, r *http.Request) {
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
			KeySpec:   string(types.KeySpecEccNistEdwards25519),
			KeyUsage:  string(types.KeyUsageTypeSignVerify),
		}
	case call.target == "Sign":
		answer = kmsSignature{
			KeyID:            body.KeyID,
			Signature:        ed25519.Sign(e.key, body.Message),
			SigningAlgorithm: body.SigningAlgorithm,
		}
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
		"AWS_ENDPOINT_URL":            url,
		"AWS_ENDPOINT_URL_KMS":        url,
		"AWS_REGION":                  "eu-central-1",
		"AWS_DEFAULT_REGION":          "",
		"AWS_ACCESS_KEY_ID":           "envkey",
		"AWS_SECRET_ACCESS_KEY":       "envsecret",
		"AWS_SESSION_TOKEN":           "",
		"AWS_PROFILE":                 "",
		"AWS_DEFAULT_PROFILE":         "",
		"AWS_MAX_ATTEMPTS":            "1",
		"AWS_EC2_METADATA_DISABLED":   "true",
		"AWS_CONFIG_FILE":             configFile,
		"AWS_SHARED_CREDENTIALS_FILE": credentialsFile,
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
