# Preview releases and verification

Use the exact release commit or a reviewed commit for source installation:

```sh
cargo install --git https://github.com/eddyflores100-lang/cargo-buildpass --rev FULL_COMMIT_SHA --locked
cargo buildpass --version
```

BuildPass is not registered at crates.io at present. Version 0.2.2 is a registry-readiness candidate only: no token or registry upload is included in CI. The packaged source can be
installed with `cargo install --path /path/to/extracted/source --locked`.

Prebuilt preview binaries are produced by a workflow restricted to this
repository's main branch. The workflow tests each selected operating system,
checks installed command behavior, records SHA-256 hashes, and requests GitHub
artifact provenance. Check the actual run and release assets; a workflow file
alone is not evidence that a release or attestation exists.

If an attested release is available, obtain the binary and expected full source
commit from the release page, then verify (GitHub CLI authentication may be
required):

```sh
gh attestation verify "$FILE" \
  --repo eddyflores100-lang/cargo-buildpass \
  --signer-workflow eddyflores100-lang/cargo-buildpass/.github/workflows/preview-release.yml \
  --signer-digest "$RELEASE_COMMIT" --source-digest "$RELEASE_COMMIT" \
  --deny-self-hosted-runners --format json
```

Do not trust the file based on a passing checksum alone. Verify the exact
version, signature, repository, workflow and source revision via an independent
trusted channel. Provenance is not a security audit or independent authorization.

The v0.2.1 preview was released with five verified attestations. See [release](https://github.com/eddyflores100-lang/cargo-buildpass/releases/tag/v0.2.1) and [attestation](https://github.com/eddyflores100-lang/cargo-buildpass/attestations/87566746). Its provenance does not cover a later source revision.
