// Package sshca is the sshca command line: it signs OpenSSH user certificates
// with a CA key that stays at the provider holding it.
//
// Usage:
//
//	sshca pubkey --ca awskms:alias/ssh-ca
//	sshca sign --ca awskms:alias/ssh-ca --pubkey ~/.ssh/id_ed25519.pub \
//	    --principal alice --validity 8h --key-id alice@laptop \
//	    --extension permit-pty
package sshca

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/meysam81/sshca/internal/awskms"
	"github.com/meysam81/sshca/internal/cert"
)

const usage = "usage: sshca pubkey|sign|version [flags]"

// Build details, set by Main.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// opener opens the CA key ref names at one provider. Each provider is one
// implementation of this type.
type opener func(ctx context.Context, ref string) (ssh.Signer, error)

// providers maps the prefix of --ca to the provider that opens the key.
// Adding a provider is one package under internal/ and one line here.
var providers = map[string]opener{"awskms": awskms.Open}

// Main runs sshca with the arguments of the process and returns its exit
// code. v, c and d are the version, commit and build date to report.
func Main(v, c, d string) int {
	version, commit, date = v, c, d
	return realMain(os.Args[1:], os.Stdout, os.Stderr)
}

// realMain runs the command line args and returns the process exit code.
func realMain(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	err := run(ctx, args, stdout, providers)
	if err == nil {
		return 0
	}
	if _, werr := fmt.Fprintln(stderr, "sshca:", err); werr != nil {
		// Nowhere left to report to; the exit code still says it failed.
		return 2
	}
	return 1
}

// run dispatches the subcommand in args against the providers in known.
// Output goes to stdout.
func run(ctx context.Context, args []string, stdout io.Writer, known map[string]opener) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "version", "--version":
		_, err := fmt.Fprintf(stdout, "sshca %s (commit %s, built %s)\n", version, commit, date)
		return err
	case "help", "-h", "--help":
		_, err := fmt.Fprintf(stdout, "%s\nRun sshca <command> --help for the flags of a command.\n", usage)
		return err
	case "pubkey":
		return runPubkey(ctx, args[1:], stdout, known)
	case "sign":
		return runSign(ctx, args[1:], stdout, known)
	default:
		return fmt.Errorf("unknown command %q; %s", args[0], usage)
	}
}

// parseFlags parses args into fs. When help was asked for it prints the flags
// to stdout and reports helped, and the command has nothing left to do. The
// flag package's own error output is discarded: the caller reports the error
// once.
func parseFlags(fs *flag.FlagSet, args []string, stdout io.Writer) (helped bool, err error) {
	fs.SetOutput(io.Discard)
	err = fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		if _, werr := fmt.Fprintf(stdout, "usage: sshca %s [flags]\n", fs.Name()); werr != nil {
			return true, werr
		}
		fs.SetOutput(stdout)
		fs.PrintDefaults()
		return true, nil
	case err != nil:
		return false, err
	case fs.NArg() > 0:
		return false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return false, nil
}

func runPubkey(ctx context.Context, args []string, stdout io.Writer, known map[string]opener) error {
	fs := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	ca := fs.String("ca", "", "CA key as <provider>:<key reference>, e.g. awskms:alias/ssh-ca")
	if helped, err := parseFlags(fs, args, stdout); helped || err != nil {
		return err
	}
	if *ca == "" {
		return errors.New("--ca is required")
	}
	ref, err := parseCARef(*ca)
	if err != nil {
		return err
	}
	signer, err := ref.open(ctx, known)
	if err != nil {
		return err
	}
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(signer.PublicKey())), "\n")
	_, err = fmt.Fprintf(stdout, "%s %s\n", line, ref.comment())
	return err
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// duration is a time.Duration flag whose parse error says what is accepted.
type duration time.Duration

func (d *duration) String() string { return time.Duration(*d).String() }

func (d *duration) Set(v string) error {
	parsed, err := time.ParseDuration(v)
	if err != nil {
		return errors.New("want a duration such as 8h, 30m or 90s")
	}
	*d = duration(parsed)
	return nil
}

func runSign(ctx context.Context, args []string, stdout io.Writer, known map[string]opener) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	var (
		principals, extensions stringList
		validity               duration
	)
	ca := fs.String("ca", "", "CA key as <provider>:<key reference>, e.g. awskms:alias/ssh-ca")
	pubPath := fs.String("pubkey", "", "path to the public key to certify")
	fs.Var(&principals, "principal", "principal to certify; repeatable")
	fs.Var(&validity, "validity", "certificate lifetime, e.g. 8h")
	keyID := fs.String("key-id", "", "certificate key id, recorded in the SSH server log")
	fs.Var(&extensions, "extension", "permission to grant, e.g. permit-pty; repeatable; none by default")
	out := fs.String("out", "", "output path; default <pubkey minus .pub>-cert.pub")
	if helped, err := parseFlags(fs, args, stdout); helped || err != nil {
		return err
	}
	if *ca == "" || *pubPath == "" {
		return errors.New("--ca and --pubkey are required")
	}
	ref, err := parseCARef(*ca)
	if err != nil {
		return err
	}
	dest := *out
	if dest == "" {
		dest = strings.TrimSuffix(*pubPath, ".pub") + "-cert.pub"
	}
	pub, err := readPublicKey(*pubPath, dest)
	if err != nil {
		return err
	}
	r := cert.Request{
		PublicKey:  pub,
		Principals: principals,
		KeyID:      *keyID,
		Validity:   time.Duration(validity),
		Extensions: extensions,
		Now:        time.Now(),
	}
	// A bad request never reaches the CA.
	if verr := r.Validate(); verr != nil {
		return verr
	}
	signer, err := ref.open(ctx, known)
	if err != nil {
		return err
	}
	// Reaching the CA can take a while (a credential refresh, a first call):
	// the validity counts from the moment of signing.
	r.Now = time.Now()
	c, err := cert.Issue(signer, r)
	if err != nil {
		return fmt.Errorf("%s: %w", ref, err)
	}
	return writeCert(dest, ssh.MarshalAuthorizedKey(c))
}

// readPublicKey reads the one public key in the file at path. It refuses a
// path that is the same file as dest, which the certificate would overwrite.
func readPublicKey(path, dest string) (ssh.PublicKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	if destInfo, statErr := os.Stat(dest); statErr == nil && os.SameFile(info, destInfo) {
		return nil, fmt.Errorf("--out %s is the public key itself", dest)
	}
	data, err := os.ReadFile(path) //nolint:gosec // reading the file the caller names is the point
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("%s holds more than one key", path)
	}
	return pub, nil
}

// writeCert puts data at dest whole or not at all: it is written beside dest,
// with mode 0600, and renamed over it. A dest that is a symlink, a device or a
// pipe is written to in place instead, as a shell redirect would: renaming
// over it would replace the link or the device itself.
func writeCert(dest string, data []byte) error {
	const inPlace = os.ModeSymlink | os.ModeDevice | os.ModeNamedPipe | os.ModeSocket
	if info, err := os.Lstat(dest); err == nil && info.Mode()&inPlace != 0 {
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			return fmt.Errorf("write certificate: %w", err)
		}
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".sshca-*")
	if err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}
	_, werr := tmp.Write(data)
	err = errors.Join(werr, tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), dest)
	}
	if err != nil {
		return fmt.Errorf("write certificate: %w", errors.Join(err, os.Remove(tmp.Name())))
	}
	return nil
}
