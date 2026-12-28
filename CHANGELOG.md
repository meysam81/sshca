# Changelog

## [0.0.6](https://github.com/meysam81/sshca/compare/v0.0.5...v0.0.6) (2026-12-28)


### Build & Dependencies

* **deps:** update actions/create-github-app-token action to v3.4.0 ([#26](https://github.com/meysam81/sshca/issues/26)) ([00b80dd](https://github.com/meysam81/sshca/commit/00b80dd467084945758b8ac8039d5b37476483e5))
* **deps:** update dependency golangci/golangci-lint to v2.16 ([#29](https://github.com/meysam81/sshca/issues/29)) ([ccd70c5](https://github.com/meysam81/sshca/commit/ccd70c5a4855b17eedc85ec619a9b1159d997aea))
* **deps:** update github/codeql-action action to v4.39.6 ([#20](https://github.com/meysam81/sshca/issues/20)) ([5f8e0ed](https://github.com/meysam81/sshca/commit/5f8e0eda4040f36491a47fd98653da7dc39fef7e))
* **deps:** update module github.com/aws/aws-sdk-go-v2/config to v1.33.30 ([#28](https://github.com/meysam81/sshca/issues/28)) ([eb66563](https://github.com/meysam81/sshca/commit/eb66563d11b6245a7effd22b80b6c7b0f4eef0d8))
* **deps:** update module github.com/aws/aws-sdk-go-v2/service/kms to v1.64.1 ([#22](https://github.com/meysam81/sshca/issues/22)) ([881095b](https://github.com/meysam81/sshca/commit/881095bbd4dcc0d4f8723014eba2ae19c8ea06fd))
* **deps:** update module golang.org/x/crypto to v0.61.0 ([#27](https://github.com/meysam81/sshca/issues/27)) ([a189603](https://github.com/meysam81/sshca/commit/a189603576272f9aac68023555dfe2e29782f36f))
* **deps:** update non-major dependencies ([#19](https://github.com/meysam81/sshca/issues/19)) ([07df07f](https://github.com/meysam81/sshca/commit/07df07f392cc4481d9b0f8aea797a5649b2fce28))
* **deps:** update ossf/scorecard-action action to v2.6.0 ([#23](https://github.com/meysam81/sshca/issues/23)) ([70e12ca](https://github.com/meysam81/sshca/commit/70e12ca452e2805d72c262127be1d0ef78939e7c))


### CI

* open the release PR with a GitHub App token, so CI runs on it ([#24](https://github.com/meysam81/sshca/issues/24)) ([67510a8](https://github.com/meysam81/sshca/commit/67510a8a1cf06721c02fcf7c74719b3944d9292d))


### Documentation

* add a screencast of signing and logging in to the README ([#25](https://github.com/meysam81/sshca/issues/25)) ([36b45d4](https://github.com/meysam81/sshca/commit/36b45d40c755fc534aa6a350458a8e7644593c53))
* add the logo to the README ([#18](https://github.com/meysam81/sshca/issues/18)) ([64e2536](https://github.com/meysam81/sshca/commit/64e253614d1c29e50dbdbb198c6eca75a7845315))

## [0.0.5](https://github.com/meysam81/sshca/compare/v0.0.4...v0.0.5) (2026-12-12)


### Build & Dependencies

* **release:** publish a brew cask and a nix package ([#16](https://github.com/meysam81/sshca/issues/16)) ([5b5cdec](https://github.com/meysam81/sshca/commit/5b5cdec4b9e60495d59fa42eba3d5551cd396ef4))

## [0.0.4](https://github.com/meysam81/sshca/compare/v0.0.3...v0.0.4) (2026-12-10)


### Build & Dependencies

* **deps:** update actions/setup-go action to v7.1.0 ([#13](https://github.com/meysam81/sshca/issues/13)) ([266180d](https://github.com/meysam81/sshca/commit/266180d000b1987136fa690b17ae31543f447182))
* **deps:** update non-major dependencies ([#12](https://github.com/meysam81/sshca/issues/12)) ([4fd8094](https://github.com/meysam81/sshca/commit/4fd8094485b71b0c3d8c529dd9b8b58eaf576a35))


### Chores

* **build:** move main to root & upgrade to go v1.27.5 ([a6b3949](https://github.com/meysam81/sshca/commit/a6b39495cd33da73d7e45eb540e42cc3ed4f886c))


### Documentation

* lead the README with why sshca exists, add a quick start and CONTRIBUTING ([#15](https://github.com/meysam81/sshca/issues/15)) ([c032a35](https://github.com/meysam81/sshca/commit/c032a353054695f09e88082e99a852c8b69c5242))

## [0.0.3](https://github.com/meysam81/sshca/compare/v0.0.2...v0.0.3) (2026-12-05)


### Bug Fixes

* **awskms:** bound the numbers of a P-384 signature ([#10](https://github.com/meysam81/sshca/issues/10)) ([9e77f5a](https://github.com/meysam81/sshca/commit/9e77f5af37d80f0f61754bd715205d0c5b7888b7))

## [0.0.2](https://github.com/meysam81/sshca/compare/v0.0.1...v0.0.2) (2026-12-04)


### ⚠ BREAKING CHANGES

* provider-agnostic CA and explicit certificate extensions ([#7](https://github.com/meysam81/sshca/issues/7))

### Features

* **awskms:** sign with ECDSA P-384 keys ([#9](https://github.com/meysam81/sshca/issues/9)) ([d2aa197](https://github.com/meysam81/sshca/commit/d2aa197b2f3a3991c260d660977d606c88cd10e4))
* provider-agnostic CA and explicit certificate extensions ([#7](https://github.com/meysam81/sshca/issues/7)) ([597a477](https://github.com/meysam81/sshca/commit/597a477eabdddb05995d5edb6c483e95780a2a76))

## 0.0.1 (2026-12-03)


### Features

* sshca, an OpenSSH certificate signer backed by AWS KMS ([f6b53a3](https://github.com/meysam81/sshca/commit/f6b53a346142dcf9aaa96bb9723665257b8e6710))


### Bug Fixes

* **cert:** Validate rejects an empty principal ([#6](https://github.com/meysam81/sshca/issues/6)) ([ede1224](https://github.com/meysam81/sshca/commit/ede1224a49d5544105954845dcef93452c11c2f6))


### Build & Dependencies

* **deps:** update actions/setup-go action to v7.1.0 ([74e5b32](https://github.com/meysam81/sshca/commit/74e5b3264c684aa9aaa349dd60d3e25560ac5adc))


### Chores

* prepare release 0.0.1 ([94be592](https://github.com/meysam81/sshca/commit/94be59285f7e09a061c037b72074bd73dd267c1c))


### CI

* harden workflows, lint rules and repository hygiene ([#3](https://github.com/meysam81/sshca/issues/3)) ([837c1bb](https://github.com/meysam81/sshca/commit/837c1bb2e47cc706e48d1941e59bad74245acbe7))
* release pipeline and sshca version ([#4](https://github.com/meysam81/sshca/issues/4)) ([965aef8](https://github.com/meysam81/sshca/commit/965aef847dc99ec8f0f55ff3536bed29f17845f7))
