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
