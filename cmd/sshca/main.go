// Command sshca signs OpenSSH user certificates with a CA key held in AWS KMS.
//
// Usage:
//
//	sshca pubkey --key alias/ssh-ca
//	sshca sign --key alias/ssh-ca --pubkey ~/.ssh/id_ed25519.pub \
//	    --principal operator --validity 8h --key-id alice --extension permit-pty
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/cert"
	"github.com/meysam81/sshca/internal/kmssigner"
)

const usage = "usage: sshca pubkey|sign|version [flags]"

// Set at release time: -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	if err := realMain(); err != nil {
		fmt.Fprintln(os.Stderr, "sshca:", err)
		os.Exit(1)
	}
}

func realMain() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// Printing the version must work without AWS configuration.
	if len(os.Args) > 1 && isVersion(os.Args[1]) {
		return run(ctx, os.Args[1:], os.Stdout, nil)
	}
	cfg, err := config.LoadDefaultConfig(ctx, configOptions(os.Getenv("AWS_PROFILE"))...)
	if err != nil {
		return fmt.Errorf("load AWS config: %w", err)
	}
	return run(ctx, os.Args[1:], os.Stdout, kms.NewFromConfig(cfg))
}

// configOptions makes a set AWS_PROFILE win over static AWS_ACCESS_KEY_ID and
// AWS_SECRET_ACCESS_KEY in the environment, which the SDK otherwise prefers.
func configOptions(profile string) []func(*config.LoadOptions) error {
	if profile == "" {
		return nil
	}
	return []func(*config.LoadOptions) error{config.WithSharedConfigProfile(profile)}
}

// run dispatches the subcommand in args. Output goes to stdout.
func run(ctx context.Context, args []string, stdout io.Writer, api kmssigner.API) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	if isVersion(args[0]) {
		_, err := fmt.Fprintf(stdout, "sshca %s (commit %s, built %s)\n", version, commit, date)
		return err
	}
	switch args[0] {
	case "pubkey":
		return runPubkey(ctx, args[1:], stdout, api)
	case "sign":
		return runSign(ctx, args[1:], api)
	default:
		return fmt.Errorf("unknown command %q; %s", args[0], usage)
	}
}

func isVersion(arg string) bool { return arg == "version" || arg == "--version" }

func runPubkey(ctx context.Context, args []string, stdout io.Writer, api kmssigner.API) error {
	fs := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	key := fs.String("key", "", "KMS key alias, e.g. alias/ssh-ca")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" {
		return errors.New("--key is required")
	}
	ca, err := kmssigner.New(ctx, api, *key)
	if err != nil {
		return err
	}
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(ca.PublicKey())), "\n")
	_, err = fmt.Fprintf(stdout, "%s %s\n", line, strings.TrimPrefix(*key, "alias/"))
	return err
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func runSign(ctx context.Context, args []string, api kmssigner.API) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	var principals, extensions stringList
	key := fs.String("key", "", "KMS key alias, e.g. alias/ssh-ca")
	pubPath := fs.String("pubkey", "", "path to the public key to certify")
	fs.Var(&principals, "principal", "principal to certify; repeatable")
	validity := fs.Duration("validity", 0, "certificate lifetime, e.g. 8h")
	keyID := fs.String("key-id", "", "certificate key id, recorded in the SSH server log")
	fs.Var(&extensions, "extension", "permission to grant, e.g. permit-pty; repeatable; none by default")
	out := fs.String("out", "", "output path; default <pubkey minus .pub>-cert.pub")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" || *pubPath == "" {
		return errors.New("--key and --pubkey are required")
	}

	data, err := os.ReadFile(*pubPath)
	if err != nil {
		return fmt.Errorf("read public key: %w", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return fmt.Errorf("parse %s: %w", *pubPath, err)
	}
	r := cert.Request{
		PublicKey:  pub,
		Principals: principals,
		KeyID:      *keyID,
		Validity:   *validity,
		Extensions: extensions,
		Now:        time.Now(),
	}
	// A bad request never reaches KMS.
	if verr := r.Validate(); verr != nil {
		return verr
	}
	ca, err := kmssigner.New(ctx, api, *key)
	if err != nil {
		return err
	}
	// Reaching the CA can take a while (a credential refresh, a first call):
	// the validity counts from the moment of signing.
	r.Now = time.Now()
	c, err := cert.Issue(ca, r)
	if err != nil {
		return err
	}
	dest := *out
	if dest == "" {
		dest = strings.TrimSuffix(*pubPath, ".pub") + "-cert.pub"
	}
	if err := os.WriteFile(dest, ssh.MarshalAuthorizedKey(c), 0o600); err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}
	return nil
}
