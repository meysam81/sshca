# Security Policy

## Supported versions

| Version        | Supported                      |
| -------------- | ------------------------------ |
| latest release | security fixes                 |
| older releases | upgrade to the latest release  |

Until the first tagged release, only `main` is supported.

## Reporting a vulnerability

Report privately through GitHub's
[security advisory form](https://github.com/meysam81/sshca/security/advisories/new).
Please do not open a public issue for a security defect.

Include what you have: the affected version, a description of the impact and,
if you have one, a minimal reproducer. A failing Go test is the most useful
thing you can send.

Expect an initial response within seven days. Confirmed issues are fixed on a
branch, released, and then disclosed in an advisory crediting the reporter
unless anonymity is requested.

## Scope

In scope: the `sshca` command and the packages under `cmd/` and `internal/`,
in particular anything that lets a certificate be issued that the requested
profile forbids (longer validity than the profile maximum, extra extensions,
critical options), that sends a request to KMS which failed validation, or
that exposes key material.

Out of scope:

- The configuration of your AWS account, the KMS key policy and IAM
  permissions, and the SSH servers that trust the CA. `sshca` only asks KMS to
  sign; who may do that is decided by the key policy.
- Defects that need a compromised Go toolchain, a compromised AWS credential,
  or write access to the machine running `sshca`.
- Vulnerabilities in a dependency that `sshca` does not reach; report those
  upstream.
