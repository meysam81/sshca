# Contributing

Thanks for looking. sshca is a small project with one maintainer, so a little
coordination saves both of us time.

- **Bugs:** open an issue with the command you ran, what you expected and what
  happened. A fix is welcome as a pull request.
- **Features:** open an issue first. sshca is meant to stay small enough to
  read in one sitting, so not every idea fits, and it is better to find out
  before you write the code.
- **Security:** never in a public issue. See [SECURITY.md](SECURITY.md).

## Build and test

You need Go, at the version `go.mod` names.

```sh
go build               # the sshca binary
scripts/coverage.sh    # tests with the race detector and the coverage floor
golangci-lint run      # the linters CI runs
```

- `scripts/coverage.sh` fails when any package is under 95 % statement
  coverage, counted from that package's own tests, or has no tests.
- No test may reach a real service. The AWS KMS provider is tested against a
  fake of the two calls it makes.
- CI also runs each fuzz target for a short time: `FuzzRequest`
  (`internal/cert`), `FuzzParseCARef` (`cmd/sshca`) and `FuzzSignP384Signature`
  (`internal/awskms`).

## Adding a provider

A provider is one function that turns a key reference into an
[`ssh.Signer`](https://pkg.go.dev/golang.org/x/crypto/ssh#Signer). Nothing
else in `sshca` knows where the key lives.

1. Add a package under `internal/` that exports
   `func Open(ctx context.Context, ref string) (ssh.Signer, error)`.
   `internal/awskms` is the model.
2. Register it under its prefix in `providers` in `cmd/sshca/main.go`.
3. Allow its SDK in the `depguard` list of `.golangci.yml`.
4. Add its row to the Providers table in the [README](README.md#providers).
5. Test it offline, to the coverage floor above.

## Pull requests

- Keep a pull request to one change, with tests for what it changes.
- Write commit messages as
  [Conventional Commits](https://www.conventionalcommits.org) (`fix: ...`,
  `feat: ...`): releases and the changelog are generated from them.

## License

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE), the license of this project.
