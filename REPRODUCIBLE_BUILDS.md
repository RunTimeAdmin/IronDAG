# Reproducible builds

The Linux `irondagd` in every release is built so that anyone can rebuild it from
the tagged source and get the same file, bit for bit. Releases also carry
checksums and signed build provenance, so you can check that a binary came from
this repository's release workflow.

## What is pinned

| Input | Where | Pinned to |
|---|---|---|
| Rust compiler | `rust-toolchain.toml`, the `toolchain:` inputs in `.github/workflows`, the builder image | 1.100.1 |
| Builder image | `Dockerfile`, `FROM rust:1.100.1-slim-bookworm@sha256:…` | an image digest |
| Debian packages in the builder (OpenSSL headers, `pkg-config`, `protoc`) | `Dockerfile`, `DEBIAN_SNAPSHOT` | snapshot.debian.org as of 10 December 2026 |
| Rust crates | `irondag-blockchain/Cargo.lock`, built with `--locked` | exact versions and checksums |
| Paths | the builder stage | `/app` and the image's `/usr/local/cargo` in every build |

The release profile (`codegen-units = 1`, thin LTO, stripped symbols) has no
nondeterministic inputs, and the build embeds no timestamps or git hashes.

The `Reproducible build` workflow builds the binary twice, with no cache, on two
different runner images (Ubuntu 24.04 and 22.04), and fails unless the two are
identical. It runs on every change to the Dockerfile, the toolchain, `Cargo.lock`
or `build.rs`, and weekly. It also checks that the toolchain pins agree.

Only the Linux binary is reproducible. The Windows and macOS binaries are built
natively by the release workflow and are covered by the checksums and provenance
below, not by a rebuild check. The runtime Docker image is pinned by digest but is
not itself bit-for-bit reproducible.

## Rebuild a release and compare

You need Docker with BuildKit (any recent Docker).

```sh
git clone https://github.com/RunTimeAdmin/IronDAG
cd IronDAG
git checkout <release tag>
docker build --no-cache --target binary --output type=local,dest=out .
sha256sum out/irondagd
```

Compare the hash with the `irondagd-x86_64-unknown-linux-gnu` line in the
release's `SHA256SUMS`. They must match.

## Check a downloaded binary

Every file in a release, `SHA256SUMS` included, has a build provenance
attestation signed through Sigstore by the release workflow. With the GitHub CLI:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify irondagd-x86_64-unknown-linux-gnu --repo RunTimeAdmin/IronDAG
```

The attestation names the workflow, commit and tag that built the file.

## Moving to a newer Rust or base image

Change these together in one pull request:

1. `channel` in `rust-toolchain.toml`.
2. Every `toolchain:` input in `.github/workflows` (the nightly fuzz job stays on its dated nightly).
3. The `FROM rust:` line in the Dockerfile, with the new image's digest
   (`docker buildx imagetools inspect rust:<version>-slim-bookworm`).
4. `DEBIAN_SNAPSHOT`, if the Debian packages should move too.

The reproducible-build workflow then confirms the pins agree and that two fresh
builds still match.
