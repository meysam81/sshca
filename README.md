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
