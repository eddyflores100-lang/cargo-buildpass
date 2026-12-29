# Cargo BuildPass

**Dependency-change review before compilation** · AliceLabs LLC · 0.2.2 released

Rust dependencies may include build scripts and procedural macros, which run
code during compilation. A lockfile diff alone does not explain changes to
resolved features, dependency edges, sources or executable compilation targets.
BuildPass creates a machine-readable inventory, compares two snapshots, and
binds review records and external tool outputs to exact snapshot digests.

It is an offline CLI and library, not a sandbox, malware scanner, identity
authority or replacement for cargo-deny, cargo-vet, Buildclamp, or a trusted
build system. It does not spawn Cargo or execute any analyzed dependency.

## New in 0.2.0: signed admission

- Hash an explicit tracked-source manifest and compare source-only changes.
- Pin reviewer and attestor Ed25519 keys in a separately controlled policy;
  verify exact request, policy, validity window, role and revocation.
- Require a complete target/toolchain/feature matrix and signed tool outcomes.
- Check artifact bytes and emit JSON or Markdown with missing evidence.
- A collector adapter supports cargo-deny, cargo-vet and GitHub's Sigstore
  attestation verifier; it does not install them or claim that their checks ran.

See [external integration guide](docs/external-integrations.md) for actual Cargo Deny, Cargo Vet and Sigstore checks. See [signed admission](docs/admission.md) for the workflow and trust model.
Adversarial regression results and limitations: [pentest](docs/pentest.md).
The legacy `gate` is still available as an **unsigned inventory comparison**;
use `admit` for authenticated review and complete tool evidence.

## Install from crates.io

The first public release is [cargo-buildpass 0.2.2](https://crates.io/crates/cargo-buildpass/0.2.2). Its downloadable crate SHA-256 matches the [attested GitHub preview release](https://github.com/eddyflores100-lang/cargo-buildpass/releases/tag/v0.2.2). Installation from the registry was independently exercised in a clean installation root.

```sh
cargo install cargo-buildpass --version 0.2.2 --locked
cargo buildpass --version
```

## Install from npm

The verified native CLI is also available as [cargo-buildpass 0.2.2 on npm](https://www.npmjs.com/package/cargo-buildpass/v/0.2.2) for Node.js 18 or later. Supported builds are Linux x64 (glibc), Windows x64 and macOS ARM64. No install-time scripts, additional downloads or JavaScript dependencies are required; the wrapper checks each native binary against the bundled SHA-256 manifest before execution.

```sh
npm install -g cargo-buildpass@0.2.2
cargo-buildpass --version
```

For other architectures, use the crates.io installation above. See [npm distribution source](https://github.com/eddyflores100-lang/cargo-buildpass/tree/npm-distribution-v0.2.2/npm) for the wrapper and reproducible artifact preparation. The npm distribution is not an independent security certification.

## Install from GitHub

Install directly from the public Git repository using a reviewed, full commit SHA:

```sh
cargo install --git https://github.com/eddyflores100-lang/cargo-buildpass --rev REVISION_SHA --locked
cargo buildpass --version
```

Use the exact commit listed on the [releases page](https://github.com/eddyflores100-lang/cargo-buildpass/releases). Do not install an unreviewed branch. The 0.2.2 version is also available on crates.io. See [release verification](docs/release.md) for binary provenance.

## Install from this source

```sh
cargo install --path . --locked
cargo buildpass --help
```

## Collect and review

Collect resolved metadata in a trusted, isolated environment using a known
Cargo binary and the same collection settings at both revisions. The lockfile,
metadata, revision and scope must come from the same immutable checkout.
Never use a secret-bearing runner for untrusted repository configuration.
Do not run arbitrary build scripts to obtain an inventory.

Example for two already-collected artifact sets (the project, target, actual
toolchain and feature-selection string must be identical):

```sh
cargo buildpass snapshot base/metadata.json base/Cargo.lock example-org/project x86_64-unknown-linux-gnu 'rustc 1.101.0' default BASE_COMMIT > base.json
cargo buildpass snapshot head/metadata.json head/Cargo.lock example-org/project x86_64-unknown-linux-gnu 'rustc 1.101.0' default HEAD_COMMIT > head.json
cargo buildpass inspect head.json
cargo buildpass diff base.json head.json > review.json
cargo buildpass gate base.json head.json
```

For trusted checkouts, one collection command is
`cargo metadata --format-version 1 --locked --offline --filter-platform x86_64-unknown-linux-gnu`.
Set explicit Cargo feature flags as appropriate and record the same selection.
BuildPass deliberately does not fetch missing dependencies. Offline resolution
can fail if the cache is incomplete; treat that as incomplete evidence.

Snapshot digest includes the exact bytes' SHA-256 of original metadata and
lockfile, normalized graph, and caller-declared scope and revision. The tool
does not independently prove that the inputs correspond or that a revision
exists. Reports identify changes to versions/sources as removed/added package
identities; package keys encode name, version and source. Local manifests are
represented relative to the workspace; dependencies outside it are rejected.
Raw metadata is not copied to the snapshot. Source URLs may still contain
private information: inspect and never publish confidential graphs.

### Review outcomes

- `inventory_unchanged`: same modeled graph and lockfile, **not** evidence
  that application code or dependency contents are unchanged or safe.
- `review_required`: graph or lockfile changed; review before building.
- `scope_mismatch`: different project, platform, toolchain or feature
  selection; collect matching snapshots first.
- `review_record_matches`: an exact digest-pair review record was supplied.
  It does not authenticate the reviewer.

Gate returns **2** for a missing/mismatched review or incompatible scope,
**1** for malformed inputs, **0** for an unchanged inventory or matching
review record. Diff outputs a report even when review is needed.

The optional approval JSON must be supplied from a **trusted reviewer-controlled
location outside the proposed changes**, not from a PR-controlled file:
```json
{"schema":1,"baseline":"<base snapshot sha256>","candidate":"<head snapshot sha256>","reviewer":"trusted reviewer","rationale":"reviewed dependency and lockfile delta"}
```
`cargo buildpass gate base.json head.json approval.json`

Use repository protection or signed authenticated review workflow outside
BuildPass to establish reviewer authority. A plain JSON record is not a
signature and cannot protect against someone controlling the gate's inputs.

### External tool evidence

Keep the original output from your independently run scanner, sandbox, or CI.
Record it against the snapshot:
```sh
cargo buildpass evidence head.json cargo-deny 'ACTUAL_VERSION' unknown deny-report.json > deny-record.json
cargo buildpass verify-evidence head.json deny-record.json deny-report.json
```
Replace `unknown` with `passed`, `failed` or `not_run` only when the trusted
producer knows that outcome. Verification checks scope and artifact bytes;
it **does not** authenticate the source, interpret a scanner report, or turn
the stated outcome into a pass. These portable records are deliberately
separate from approval. Integrate them with existing signed provenance rather
than inventing an attestation format that claims execution.

## CI

The binary can run in GitHub Actions, GitLab CI, Forgejo/Codeberg, or locally
without API credentials. See [CI trust boundary](docs/ci.md) for an example
portable gate and deployment constraints. An external GitHub Actions three-OS matrix is configured; consult its
actual run status rather than treating configuration as a passing test. BuildPass itself uses a small Rust dependency set; inspect its
own lockfile before building.

## Test

```sh
cargo test --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
```

[Threat model](docs/threat-model.md) · [Validation](docs/validation.md)

## Contribute

We welcome reproducible independent reviews, benchmarks and interoperability examples.
See [open collaboration issues](https://github.com/eddyflores100-lang/cargo-buildpass/issues), [contribution guidance](CONTRIBUTING.md) and [security reporting](SECURITY.md).

MIT licensed. Source and the published crate are available for independent review. See [LICENSE](LICENSE).
