package awskms

import (
	"context"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"golang.org/x/crypto/ssh"
)

// Open returns a signer for the AWS KMS key ref names: a key id, an alias
// ("alias/ssh-ca") or an ARN. Credentials and region come from the default
// AWS chain; a set AWS_PROFILE wins over static AWS_* keys.
func Open(ctx context.Context, ref string) (ssh.Signer, error) {
	cfg, err := config.LoadDefaultConfig(ctx, configOptions(os.Getenv("AWS_PROFILE"))...)
	if err != nil {
		return nil, fmt.Errorf("load AWS config: %w", err)
	}
	return New(ctx, kms.NewFromConfig(cfg), ref)
}

// configOptions makes a set AWS_PROFILE win over static AWS_ACCESS_KEY_ID and
// AWS_SECRET_ACCESS_KEY in the environment, which the SDK otherwise prefers.
func configOptions(profile string) []func(*config.LoadOptions) error {
	if profile == "" {
		return nil
	}
	return []func(*config.LoadOptions) error{config.WithSharedConfigProfile(profile)}
}
