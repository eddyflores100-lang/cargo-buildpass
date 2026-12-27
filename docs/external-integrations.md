# Reproducible external checks (preview)

BuildPass is an evidence-binding tool, not a supply-chain scanner or an endorsement
of any dependency. The external tools below must be run independently in a
trusted, immutable checkout. The collector does not launch untrusted build
scripts deliberately, but Cargo metadata may consult repository/toolchain
configuration. Never run these commands on an untrusted PR with credentials.

The Python adapter requires Python 3.11+. It records actual version, return
code, captured output and output SHA-256, and input file hashes before and
after execution. It caps output and execution time. It will not overwrite
an existing evidence file. These are unsigned local observations, not proof
that a trusted scanner ran or that the graph was collected from a named Git
revision. Pin the executable, including any Cargo subcommand resolved from
a controlled PATH, and keep the toolchain, policies, build files, audit data,
and external credentials outside the candidate's control.

## Cargo Deny

Use the [official Cargo Deny CLI](https://embarkstudios.github.io/cargo-deny/cli/check.html).
First, from a trusted environment, update the advisory data and cache with
the verified tool, inspect the expected policy, and record the advisory
database revision and date independently. Then, after populating those
caches:

```sh
mkdir -p /tmp/buildpass-evidence
python3 examples/collect-tool.py cargo-deny \
  --binary /opt/trusted-tools/cargo-deny \
  --version 'cargo-deny 0.22.3' --cwd . \
  --deny-config /opt/trusted-policy/deny.toml \
  --output /tmp/buildpass-evidence/deny.json
```

The adapter passes `--frozen` so it does not update Cargo.lock or fetch during
check execution. Missing cached data is not a pass. Cargo Deny 0.22.3 was run
against this exact locked crate graph, returning successful advisories, bans,
licenses and sources checks with duplicate-version warnings retained.
The configured policy does not establish the absence of all vulnerabilities,
and frozen advisory data may be stale; a production attestor must record and
enforce freshness separately.

## Cargo Vet

A starting [Cargo Vet audit store](https://mozilla.github.io/cargo-vet/setup.html)
is provided under `supply-chain/`. It deliberately has **no exemptions, no
local audits, no imports, and no blanket trusted publishers**. Initializing
with automatic exemptions would give a misleadingly successful result; do
not do that. This is a real audit backlog, not a completed vet certification.

```sh
# Ensure cargo-vet 0.10.5 is first on a trusted PATH. Cargo sets CARGO when
# dispatching its subcommand.
python3 examples/collect-tool.py cargo-vet \
  --binary /opt/trusted-rust/bin/cargo \
  --version 'cargo-vet 0.10.5' --cwd . \
  --vet-store /opt/trusted-policy/supply-chain \
  --output /tmp/buildpass-evidence/vet.json
```

Use the repository's store only when the checked revision is under the
control of your reviewer, not an untrusted proposed change. The adapter
rejects stores containing any exemptions and runs locked/frozen with registry
suggestions and automatic exemption minimization disabled. This does not
validate individual audits, custom criteria or publisher trust policy:
those must be independently reviewed. Against the initial empty audit
store, Cargo Vet 0.10.5 actually exited 255 with 39 dependency versions
missing `safe-to-deploy` criteria.

For legitimate external coverage, review the official
[peer registry](https://github.com/mozilla/cargo-vet/blob/main/registry.toml),
audit criteria and exact audit content, then explicitly import only approved
peer audits per the [official documentation](https://mozilla.github.io/cargo-vet/importing-audits.html).
Pin the audit source revision, preserve authorship, review import changes in
the trusted control plane, record the returned imports.lock, and run the
locked check again. A Mozilla import candidate was considered at
[b95be0fe1e184f0f23e4b54d6282c2d63ab2c7e3](https://github.com/mozilla/supply-chain/tree/b95be0fe1e184f0f23e4b54d6282c2d63ab2c7e3).
This environment rejected the HTTPS certificate chain (UnknownIssuer);
no import was accepted and no peer audits are claimed. Do not bypass TLS.
A subsequent [peer coverage experiment](peer-audit-coverage.md) retrieved pinned feeds with verified HTTPS and found candidate coverage for eight package versions, without changing the approved store.
Publish missing audit tasks for independent reviewers and retain failure
status until the locked vet check actually succeeds.

## Sigstore / GitHub Artifact Attestations

A trusted GitHub-hosted runner on a reviewed branch or explicitly approved
immutable release commit may generate provenance for the binary it **actually
built**. Do not attest an unrelated/local binary or run PR code with write
permissions. GitHub first-party action
[actions/attest v4.2.2](https://github.com/actions/attest/tree/1e69f48acb82d1966a394da916b4c1698aa569d6)
was verified against its signed Git commit. A minimal fragment for a
trusted workflow job (not a ready-made privileged pull_request job):

```yaml
permissions:
  contents: read
  id-token: write
  attestations: write
steps:
  # Checkout and build the reviewed, immutable source first with pinned tools.
  - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6
    with:
      subject-path: target/release/cargo-buildpass
```

Prefer separate build and attestation jobs if your builder can securely
bind the exact immutable artifact across jobs; restrict privileged jobs to
trusted reviewed code. For Windows use the actual .exe path. Consult
[GitHub's official workflow guidance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
for requirements and availability.

From a clean verifier environment with a read-authorized GitHub CLI,
obtain the exact source and signer commit digests independently of the
artifact. For a non-reusable workflow at that same reviewed revision:

```sh
python3 examples/collect-tool.py gh-attestation \
  --binary /opt/trusted-tools/gh \
  --version "$( /opt/trusted-tools/gh --version )" --cwd . \
  --artifact downloaded/cargo-buildpass \
  --repo OWNER/REPO --signer-workflow OWNER/REPO/.github/workflows/release.yml \
  --signer-digest "${TRUSTED_SIGNER_COMMIT:?}" \
  --source-digest "${TRUSTED_SOURCE_COMMIT:?}" \
  --output /tmp/buildpass-evidence/provenance.json
```

The expected digests must be exact 40-character lowercase Git SHAs.
In reusable workflows the source and signer may differ. The adapter uses
online verification, exact repository/workflow/commit scope, rejects
self-hosted runners, checks the binary's digest before and after, and
treats empty or malformed verification output as unknown. Trusted workflow
claims are not proof of security or organizational authorization.
No GitHub attestation for the locally built binary was verified: the actual
gh 2.108.0 invocation exited 4 because authentication was unavailable.
Only a successful verification against a genuine attested artifact is
evidence. Subsequently, the [v0.2.1 release](https://github.com/eddyflores100-lang/cargo-buildpass/releases/tag/v0.2.1) and its [GitHub attestation](https://github.com/eddyflores100-lang/cargo-buildpass/attestations/87566746) were verified against the exact release workflow and commit; a modified crate was rejected. These statements apply to that release, not to arbitrary local or future builds. Review output before distribution: raw tool logs can contain
workspace paths and other private information.

## Validation

`python3 examples/test-collect-tool.py` passed 11 synthetic regression tests
on each of three rounds (33 checks). They cover version mismatch, missing
store, exemptions, failure, pre/post mutation, digest requirements, output
structure, cap and timeout. These are not external attestations. See
[evidence](../evidence/external-integrations.json) for the sanitized actual
observations from the collector.
