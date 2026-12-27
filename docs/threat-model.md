# Threat model

**Detects** modeled graph changes, lockfile byte changes, new/removed versions
or sources, feature and edge changes including target/kind, declared MSRV
changes, build-script/proc-macro target changes, incomplete graph references,
mismatched scope, and changes to recorded artifact bytes.

**Does not detect** malicious package contents, behavior of any build script,
source edits that preserve metadata and lockfile, rustc flags/environment,
target-specific code paths not represented by collected metadata, poisoned
Cargo caches, forged inputs, or a malicious collector/reviewer. No runtime
permissions are enforced. A SHA-256 digest detects mismatch against a known
trusted digest; a malicious writer can recompute it. No signing or identity
verification is implemented. No verdict is a safety certification.

Collect with a pinned, trusted toolchain, isolated without credentials.
Independently establish source tree/revision and artifact integrity; use
cargo-vet, cargo-deny, sandboxing or other controls as appropriate. Keep review
authority outside the PR. Do not pass confidential metadata, project names or
report output to unapproved services. JSON is treated as data; input files are
bounded to 64 MiB and must be regular files. CLI errors are escaped.

## Schema 2 addition

Authenticated admission verifies signed reviewer/attestor claims, applies
trusted policy validity and revocation, checks candidate and baseline source
manifest digests, and requires an explicit target/tool evidence matrix. It
does not authenticate the collector or build host, prove matrix provenance,
provide a secure key store, inspect actual dependency code, or implement
an OS sandbox. Deliberately keep the old unsigned gate distinct from admit.

## Adversarial input hardening

All JSON entering the CLI and metadata capture is checked for duplicate
decoded object keys, trailing documents, parser recursion and bounded sizes.
Object keys are limited to 4096 bytes, arrays and objects to 100,000 entries,
input documents to 64 MiB. Source manifests restrict paths to a portable
ASCII subset, reject Windows device names/trailing dots or spaces and
case-insensitive reserved directories and file/descendant conflicts. Weak
Ed25519 public keys are rejected before policy hashing. Evidence signatures
and scope are verified before reading evidence files; the artifact root is
still supplied by a trusted operator. Private seed input is bounded,
regular-file-only, and buffers use best-effort zeroization. This does not
ensure memory never holds copies, prevent malicious local processes, or
replace a vaulted key. See [pentest](pentest.md) for the reproduced findings
and limits.
