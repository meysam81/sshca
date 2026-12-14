<p align="center">
  <img src="assets/logo/sshca.svg" alt="" width="120" height="120">
</p>

<h1 align="center">sshca</h1>

<p align="center">
  <strong>Signs short-lived OpenSSH user certificates with a CA key that never leaves the service holding it; today that is AWS KMS. One small command: no server to run, and no CA private key on anyone's disk.</strong>
</p>

<p align="center">
  <a href="https://github.com/meysam81/sshca/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/meysam81/sshca/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white&style=flat-square"></a>
  <a href="https://github.com/meysam81/sshca/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/meysam81/sshca?label=release&logo=github&style=flat-square"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/meysam81/sshca?style=flat-square"></a>
  <a href="https://developer.mend.io/github/meysam81/sshca"><img alt="Renovate" src="https://img.shields.io/badge/renovate-enabled-1f8b4c?logo=renovatebot&logoColor=white&style=flat-square"></a>
  <br>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/meysam81/sshca?logo=go&logoColor=white&style=flat-square"></a>
  <a href="#providers"><img alt="CA key held in AWS KMS" src="https://img.shields.io/badge/CA%20key-AWS%20KMS-FF9900?style=flat-square"></a>
  <a href="#install"><img alt="Binaries for Linux, macOS and Windows" src="https://img.shields.io/badge/binaries-linux%20%7C%20macOS%20%7C%20windows-2496ED?style=flat-square"></a>
</p>

<p align="center">
  <img src="assets/demo.gif" alt="sshca signs alice's key with the CA key in AWS KMS, ssh-keygen -L shows a certificate valid for 8 hours, and ssh logs in as alice to a server that trusts only the CA">
</p>

An SSH certificate authority lets a server trust one CA key instead of a list
of everyone's public keys, and lets you hand out access that expires on its
own. The usual way to run one is `ssh-keygen -s` with the CA private key in a
file: whoever copies that file can sign a certificate for any user, for any
length of time, and nothing records it.

`sshca` does the same signing with the key held at a
[provider](#providers), and only asks the provider to sign. With AWS KMS, who
may sign is the key policy, and
[CloudTrail records every call](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html).

```console
$ sshca sign --ca awskms:alias/ssh-ca --pubkey ~/.ssh/id_ed25519.pub \
    --principal alice --validity 8h --key-id alice@laptop \
    --extension permit-pty --extension permit-port-forwarding

$ ssh-keygen -L -f ~/.ssh/id_ed25519-cert.pub
        Type: ssh-ed25519-cert-v01@openssh.com user certificate
        Public key: ED25519-CERT SHA256:KR/eSr9SULtqM4ch4QPfNQI0/F13EnhPFoivo2LbMHM
        Signing CA: ED25519 SHA256:zragBHzTT9MZ1HfpceLNo3D6ns2Hz0rZiiVuiE3S5h0 (using ssh-ed25519)
        Key ID: "alice@laptop"
        Serial: 12500298261224038718
        Valid: from 2026-12-10T08:09:14 to 2026-12-10T16:14:14
        Principals:
                alice
        Critical Options: (none)
        Extensions:
                permit-port-forwarding
                permit-pty
```

That certificate is real output of the `sign` command, made with a throwaway
local key standing in for KMS.

## Quick start

You need a KMS key of spec `ECC_NIST_EDWARDS25519` or `ECC_NIST_P384`, AWS
credentials allowed to call `kms:GetPublicKey` and `kms:Sign` on it, and
`sshca` on your `PATH` (see [Install](#install)).

1. Print the CA public key:

   ```sh
   sshca pubkey --ca awskms:alias/ssh-ca
   ```

   It prints one line in `authorized_keys` format. Its comment is the last
   path segment of the key reference, here `ssh-ca`.

2. On each server, save that line to a file and name the file in
   `sshd_config`, then reload `sshd`:

   ```text
   TrustedUserCAKeys /etc/ssh/ssh-ca.pub
   ```

3. Sign your own public key with the command under
   [Sign a certificate](#sign-a-certificate). The certificate is written next
   to the key, as `~/.ssh/id_ed25519-cert.pub`.

4. Log in. `ssh` offers the certificate that sits next to the key, and with
   its default settings the server accepts it when one of the principals is
   the account you log in to:

   ```sh
   ssh alice@server
   ```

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

`--ca`, `--pubkey`, `--key-id`, `--validity` and at least one `--principal`
are required. A request that fails these checks is refused before the
provider is contacted.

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

A provider is one function that turns a key reference into an
[`ssh.Signer`](https://pkg.go.dev/golang.org/x/crypto/ssh#Signer), and nothing
else in `sshca` knows where the key lives.
[CONTRIBUTING.md](CONTRIBUTING.md#adding-a-provider) has the steps to add one.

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

## Contributing and security

Bug reports and fixes are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
Please report vulnerabilities privately, as [SECURITY.md](SECURITY.md)
describes.

## License

[Apache-2.0](LICENSE).

---

If sshca is useful to you, a [star](https://github.com/meysam81/sshca) helps
other people find it.
