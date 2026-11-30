# sshca

[![CI](https://img.shields.io/github/actions/workflow/status/meysam81/sshca/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white&style=flat-square)](https://github.com/meysam81/sshca/actions/workflows/ci.yml)
[![Go Reference](https://img.shields.io/badge/pkg.go.dev-reference-007d9c?logo=go&logoColor=white&style=flat-square)](https://pkg.go.dev/github.com/meysam81/sshca)
[![Go Report Card](https://goreportcard.com/badge/github.com/meysam81/sshca?style=flat-square)](https://goreportcard.com/report/github.com/meysam81/sshca)
[![Go Version](https://img.shields.io/github/go-mod/go-version/meysam81/sshca?logo=go&logoColor=white&style=flat-square)](go.mod)
[![Latest Release](https://img.shields.io/github/v/release/meysam81/sshca?logo=github&label=release&style=flat-square)](https://github.com/meysam81/sshca/releases/latest)
[![License](https://img.shields.io/github/license/meysam81/sshca?style=flat-square)](LICENSE)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-FE5196?logo=conventionalcommits&logoColor=white&style=flat-square)](https://www.conventionalcommits.org)
[![Renovate](https://img.shields.io/badge/renovate-enabled-1f8b4c?logo=renovatebot&logoColor=white&style=flat-square)](https://developer.mend.io/github/meysam81/sshca)

`sshca` signs short-lived OpenSSH user certificates with a CA key held in AWS
KMS. The CA private keys (Ed25519) live in KMS and never leave it: `sshca`
only asks KMS to sign.

AWS credentials and region come from the default AWS chain (`AWS_PROFILE`,
`AWS_REGION`). `AWS_PROFILE` wins over static `AWS_*` keys in the environment.

## Print the CA public key

```sh
sshca pubkey --key alias/ssh-ca
```

Prints a line in `authorized_keys` format, commented `ssh-ca`, for
`TrustedUserCAKeys`.

## Sign a certificate

```sh
sshca sign --key alias/ssh-ca --pubkey ~/.ssh/id_ed25519.pub \
  --principal operator --validity 8h --key-id alice --profile operator
```

Writes `~/.ssh/id_ed25519-cert.pub` (override with `--out`). `--principal` can
be repeated.

| Profile    | Max validity | Extensions                              |
| ---------- | ------------ | --------------------------------------- |
| `operator` | 8h           | `permit-pty`, `permit-port-forwarding`  |
| `ci`       | 1h           | `permit-port-forwarding`                |

Certificates are valid from 5 minutes before signing, carry a random serial
and no critical options.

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
