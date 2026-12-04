# sshca

[![CI](https://img.shields.io/github/actions/workflow/status/meysam81/sshca/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white&style=flat-square)](https://github.com/meysam81/sshca/actions/workflows/ci.yml)
[![Go Reference](https://img.shields.io/badge/pkg.go.dev-reference-007d9c?logo=go&logoColor=white&style=flat-square)](https://pkg.go.dev/github.com/meysam81/sshca)
[![Go Report Card](https://goreportcard.com/badge/github.com/meysam81/sshca?style=flat-square)](https://goreportcard.com/report/github.com/meysam81/sshca)
[![Go Version](https://img.shields.io/github/go-mod/go-version/meysam81/sshca?logo=go&logoColor=white&style=flat-square)](go.mod)
[![Latest Release](https://img.shields.io/github/v/release/meysam81/sshca?logo=github&label=release&style=flat-square)](https://github.com/meysam81/sshca/releases/latest)
[![License](https://img.shields.io/github/license/meysam81/sshca?style=flat-square)](LICENSE)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-FE5196?logo=conventionalcommits&logoColor=white&style=flat-square)](https://www.conventionalcommits.org)
[![Renovate](https://img.shields.io/badge/renovate-enabled-1f8b4c?logo=renovatebot&logoColor=white&style=flat-square)](https://developer.mend.io/github/meysam81/sshca)

`sshca` signs short-lived OpenSSH user certificates with a CA key that never
leaves the service holding it: `sshca` only asks that service to sign. The key
can live at any supported [provider](#providers). AWS KMS is the first.

## Print the CA public key

```sh
sshca pubkey --ca awskms:alias/ssh-ca
```

Prints a line in `authorized_keys` format for `TrustedUserCAKeys`. Its comment
is the last path segment of the key reference, here `ssh-ca`.

## Sign a certificate

```sh
sshca sign --ca awskms:alias/ssh-ca --pubkey ~/.ssh/id_ed25519.pub \
  --principal alice --validity 8h --key-id alice@laptop \
  --extension permit-pty --extension permit-port-forwarding
```

Writes `~/.ssh/id_ed25519-cert.pub` (override with `--out`). The file is
written whole or not at all, with mode `0600`, replacing a file already there.
An `--out` that is a symlink or a device is written to in place instead.

| Flag          | Meaning                                                                          |
| ------------- | -------------------------------------------------------------------------------- |
| `--ca`        | The CA key, as `<provider>:<key reference>`. See [Providers](#providers)         |
| `--pubkey`    | The public key to certify: a file holding one key                                |
| `--principal` | A name the certificate is valid for. Repeat the flag; a comma list is refused    |
| `--validity`  | The lifetime: `8h`, `30m`, `90s`                                                 |
| `--key-id`    | Recorded by the SSH server in its log at every login                             |
| `--extension` | A permission to grant. Repeat the flag. None by default                          |
| `--out`       | Where the certificate goes. Default: the public key's path, `.pub` → `-cert.pub` |

### Extensions

A certificate grants nothing unless asked. Without `permit-pty` it cannot open
an interactive terminal. This differs from `ssh-keygen`, which grants every
`permit-*` extension unless told otherwise.

| Extension                 | Permits                                               |
| ------------------------- | ----------------------------------------------------- |
| `permit-pty`              | A terminal                                            |
| `permit-port-forwarding`  | Port forwarding, which includes jumping through hosts |
| `permit-agent-forwarding` | Agent forwarding                                      |
| `permit-X11-forwarding`   | X11 forwarding                                        |
| `permit-user-rc`          | Running `~/.ssh/rc` at login                          |
| `no-touch-required`       | A FIDO key signing without a touch                    |

An extension defined outside OpenSSH is named `name@domain`. Anything else is
refused: the SSH server ignores an extension it does not know, so a typo would
grant nothing and say nothing.

### What a certificate carries

Certificates are valid from 5 minutes before signing, carry a random serial
and no critical options. There is no maximum validity: the caller chooses it.
Who may sign, and with which key, is decided at the provider (for AWS KMS, the
key policy).

## Providers

| Prefix   | Key reference                                              | Notes                                                                    |
| -------- | ---------------------------------------------------------- | ------------------------------------------------------------------------ |
| `awskms` | A key id, an alias (`alias/ssh-ca`), a key or an alias ARN | Ed25519 (`ECC_NIST_EDWARDS25519`) and ECDSA P-384 (`ECC_NIST_P384`) keys |

KMS signs up to 4096 bytes with an Ed25519 key, which only a certificate with
a very long list of principals reaches. With an ECDSA key KMS sets no limit,
and OpenSSH's own apply (256 principals, for one).

`awskms` takes credentials and region from the default AWS chain
(`AWS_PROFILE`, `AWS_REGION`). A set `AWS_PROFILE` wins over static `AWS_*`
keys in the environment.

### Adding a provider

A provider is one function that turns a key reference into an
[`ssh.Signer`](https://pkg.go.dev/golang.org/x/crypto/ssh#Signer). Nothing
else in `sshca` knows where the key lives.

1. Add a package under `internal/` that exports
   `func Open(ctx context.Context, ref string) (ssh.Signer, error)`.
   `internal/awskms` is the model.
2. Register it under its prefix in `providers` in `cmd/sshca/main.go`.
3. Allow its SDK in the `depguard` list of `.golangci.yml`.
4. Add its row to the table above.
5. Test it offline. CI holds every package to 95 % statement coverage, and no
   test may reach a real service.

## Design notes

A CA signer should be small enough to read in one sitting. `sshca` uses the
standard library's `flag` package and a short, linted list of dependencies:
`golang.org/x/crypto` and the SDK of each provider.

## Install

Download the archive for your platform from the
[latest release](https://github.com/meysam81/sshca/releases/latest) (Linux,
macOS and Windows, on amd64 and arm64), unpack it and put `sshca` on your
`PATH`.

```sh
sshca version
```

## Verify a release

Every release ships `checksums.txt` and an SBOM (SPDX) for each archive. From
the first release made while the repository is public, `checksums.txt` is also
signed with [cosign](https://github.com/sigstore/cosign) (keyless, through the
release workflow) and has a GitHub build provenance attestation.

Verify the signature on `checksums.txt`, then the archive against it:

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity https://github.com/meysam81/sshca/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

Or check the provenance of an archive with the GitHub CLI:

```sh
gh attestation verify sshca_linux_amd64.tar.gz --repo meysam81/sshca
```
