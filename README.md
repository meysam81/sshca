# sshca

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
