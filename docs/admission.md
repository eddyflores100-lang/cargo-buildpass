# Authenticated admission (schema 2)

**Inputs are supplied by trusted operators, not untrusted pull requests.**
BuildPass is a verifier of scoped signed claims, not a build sandbox. It
cannot establish source completeness, key custody, or producer honesty by
itself. The policy file, trusted clock and verification binary must be
governed independently of the proposed code. Private keys never belong in a
checkout, CI job that builds untrusted code, or evidence archive. A revoked
key is rejected even for an old claim. The policy digest changes when keys
are rotated/revoked, so existing claims require re-approval. The system does
not distribute revocation lists or synchronize clocks.

## 1. Source

In a trusted, immutable checkout, export the complete tracked file list with
Git (including manifests and root lockfile); exclude neither relevant build
configuration nor source files. Git submodules, symlinks, non-ASCII paths (portable ASCII subset), case
collisions, reserved names, file/directory conflicts and paths outside the root
are not supported. File modes and
untracked files are not hashed. Collect them separately if they are inputs.
For a Git checkout, compare the source list against the expected tree and
reject a dirty workspace. The explicit list avoids accidentally traversing
a user's private files; do not use a PR-controlled arbitrary list.

```sh
git ls-files -z | python3 -c 'import sys,json; print(json.dumps([p.decode("utf-8") for p in sys.stdin.buffer.read().split(b"\0") if p]))' > /tmp/tracked.json
cargo buildpass source . /tmp/tracked.json > /tmp/source.json
cargo buildpass source-id /tmp/source.json
cargo buildpass verify-source . /tmp/source.json
```

Do this independently for base and candidate. The source record is a path to
SHA-256 mapping. It does not reveal file contents. It is limited to 20,000
files, 64 MiB each and 512 MiB total. Its path rules are deliberately strict.
Use immutable, isolated checkouts; it is not a race-resistant file sandbox.
The verify-source command independently rehashes the listed files; it does not prove the list is exhaustive.
The v2 request also requires root Cargo.toml/Cargo.lock, checks the lock hash
against every corresponding snapshot, and requires identical project and
scope at base/head. Metadata-to-source correspondence must still be checked
by the trusted collector.

## 2. Policy, request, keys

The JSON structures live in `src/admission.rs`. The policy schema is 2:
`project`, `required_targets` (each `target`, `toolchain`,
`feature_selection`), `required_tools` (tool name to exact version),
`max_age_seconds` (1–2678400) and `keys` (key ID to public_key (32-byte hex),
role reviewer/attestor, valid_from/valid_until Unix seconds and revoked).
Distinct key IDs cannot reuse a public key. Keep a signed/reviewed copy of
this policy in the trusted control plane.

`Request` (schema 2) contains project, base_revision, candidate_revision,
base_source, candidate_source, and rows of {base, candidate} v1 snapshot
envelopes. Include every target in the trusted policy.
Use `cargo buildpass policy-id policy.json` and `request-id request.json`
to compute their digests.

A reviewer provides a claim (schema 2) with kind "approval", exact policy
and request SHA-256, key_id, issued_at, expires_at and rationale; set target,
tool, tool_version, artifact_sha256 and outcome to null. A tool attestor
uses kind "tool" and sets all these fields (target matching the matrix, pinned
tool/version, hash of exact artifact bytes, outcome passed/failed/not_run/unknown).
Approve only after reviewing the actual diff, collected source and tool outputs.

The `sign-claim` command accepts a 32-byte hex Ed25519 seed stored in a secure
external file; on Unix the file must be owner-only. On other OSes protect
the file with local ACLs. `public-key` derives its public counterpart.
Prefer an organization's dedicated signing environment/key vault; this
preview CLI does not generate or manage production keys. No fixture key is
a trusted key. Signed message is the versioned domain-separation prefix
`cargo-buildpass:claim:v2\0` plus deterministic Rust JSON serialization
of the typed Claim. Other implementations must reproduce these exact bytes;
this is not RFC 8785, DSSE or in-toto.

## 3. Collect external evidence

Use [cargo-deny](https://embarkstudios.github.io/cargo-deny/cli/check.html),
[cargo-vet](https://mozilla.github.io/cargo-vet/configuring-ci.html),
and [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify)
independently. The provided Python adapter records actual version, exit code
and output, fails closed on version mismatches/unavailable tools and does not
accept arbitrary shell commands. It must run in a trusted, isolated checkout
with pinned configs, dependency cache and advisory data. It does not validate
the scanner configuration, freshness or audited coverage. For vet, never
auto-generate exemptions to get a pass. For provenance, supply an exact
repository, signer workflow, signer digest and source digest from the trusted
control plane; verify the subject and trust expected repository identity.
The gh adapter uses online verification; do not pass account credentials
to untrusted code.

After review of the independently collected results, construct a tool claim
using the real version, outcome and artifact SHA-256. Sign only in the
trusted signing environment. The adapter's unsigned exit-zero report itself
does not grant approval; it also does not prove that the compiler ran.

## 4. Admission

Create input.json as {request: ..., approvals: [signed claim...],
evidence: [{record: signed tool claim, artifact_path: "deny.log"}, ...]}.
The artifact path is relative to a dedicated evidence directory, never a
secrets directory. No symlinks or traversal. Use a current Unix timestamp
from the trusted runner (do not accept a timestamp chosen by the PR).

```sh
cargo buildpass admit policy.json input.json ./evidence "$(date +%s)"
cargo buildpass admit policy.json input.json ./evidence "$(date +%s)" markdown
```

Exit 0: policy-evidence requirements satisfied, **not a security certification**.
Exit 2: missing platform/tool, failed/not-run/unknown output, or unsigned
source/graph delta. Exit 1: malformed, expired, revoked, mismatched, duplicate
or invalid evidence. Only an authorized reviewer may approve changes. Attestor
claims are checked against the policy and exact request. The artifact hash
ties the bytes to the statement, not to independently observed execution.
A complete three-platform matrix requires real collection on all three; a
synthetic Windows/macOS fixture is not a physical platform test.
