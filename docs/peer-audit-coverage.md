# Peer audit coverage experiment — 2026-12-27

This is **candidate coverage**, not a passing Cargo Vet policy or an independent
review of BuildPass. The checked production audit store remains empty. We
retrieved the nine official Cargo Vet peer feeds from immutable Git revisions
using verified HTTPS, parsed their explicit version/delta records, retained
original audit authors and source links, excluded publisher trust, wildcard
audits, custom criteria mappings and non-importable entries, and ran Cargo Vet
0.10.5 against a temporary store. No automatic exemptions were created.

The peer candidate included 352 explicit records relating to the 39 locked
registry package versions. `cargo vet --locked --frozen --no-registry-suggestions --no-minimize-exemptions`
returned exit 255: 8 of 39 versions covered in the experimental graph, 31
still missing `safe-to-deploy`. This is not authorization to adopt the peer
trust policy. Coverage does not imply lack of vulnerabilities or independent
review of our application. The earlier HTTPS error was not bypassed.

Covered in the candidate: block-buffer 0.10.4, fiat-crypto 0.3.0, hex 0.4.3,
quote 1.0.47, rustc_version 0.4.1, semver 1.0.28, sha2 0.10.9, subtle 2.6.1.

## Remaining review tasks (31)

- `block-buffer 0.12.3`
- `cfg-if 1.0.5`
- `cpufeatures 0.2.17`
- `cpufeatures 0.3.2`
- `crypto-common 0.1.7`
- `crypto-common 0.2.2`
- `curve25519-dalek 5.1.1`
- `curve25519-dalek-derive 0.1.1`
- `digest 0.10.7`
- `digest 0.11.3`
- `ed25519 3.0.0`
- `ed25519-dalek 3.0.0`
- `generic-array 0.14.7`
- `hybrid-array 0.4.16`
- `itoa 1.0.19`
- `libc 0.2.192`
- `memchr 2.8.4`
- `proc-macro2 1.0.112`
- `serde 1.0.230`
- `serde_core 1.0.230`
- `serde_derive 1.0.230`
- `serde_json 1.0.157`
- `sha2 0.11.0`
- `signature 3.0.0`
- `syn 2.0.119`
- `syn 3.0.10`
- `typenum 1.20.1`
- `unicode-ident 1.0.27`
- `version_check 0.9.5`
- `zeroize 1.9.2`
- `zmij 1.0.23`

## Pinned public source feeds

- [actix](https://raw.githubusercontent.com/actix/supply-chain/321d5fa8d86645999606d54f8a19e032bb396808/audits.toml) (pinned commit 321d5fa8d866, SHA-256 `38f9b9a5bbcfa1829248920276ebe641d3aa4b87fb0c031d8e28a1befec0dd83`)
- [ariel-os](https://raw.githubusercontent.com/ariel-os/ariel-os/00b3173a5c2bdb04f1f416473c759adb948e1cf5/supply-chain/audits.toml) (pinned commit 00b3173a5c2b, SHA-256 `a711500e43f31c3290c3c2ac5ba2f2c29b45e96242fd113a93ea2ce6234606a5`)
- [bytecode-alliance](https://raw.githubusercontent.com/bytecodealliance/wasmtime/2984ebe33cde25d67ea118063785fd101690c13b/supply-chain/audits.toml) (pinned commit 2984ebe33cde, SHA-256 `25bcdfa9e6a41b7140d3a503a14f8530183f3affe677f7fb50fc3a19e1beaa49`)
- [embark-studios](https://raw.githubusercontent.com/EmbarkStudios/rust-ecosystem/bc9f6c527108a8b79b74d44121aed574e7b5e526/audits.toml) (pinned commit bc9f6c527108, SHA-256 `c8d3cd352b3b8528e131054be3701357ec26495b1db7148896503a1c42ab9418`)
- [fermyon](https://raw.githubusercontent.com/fermyon/spin/61483f96832ebc6b56874faee77c2eeb668558af/supply-chain/audits.toml) (pinned commit 61483f96832e, SHA-256 `68ff32b3e44588892c92fd71ca995238cb1136c7289754da73b31e6010d3c0b4`)
- [google](https://raw.githubusercontent.com/google/supply-chain/640a51eb32e2f47d7ee8017a128485f7e1ce6780/audits.toml) (pinned commit 640a51eb32e2, SHA-256 `3d933832eb671c4c470ccead30df5ab4321a62f7848115206adf282a50ddb0ea`)
- [isrg](https://raw.githubusercontent.com/divviup/libprio-rs/4d36dfd701879872b5389912b554ae130cb7f18a/supply-chain/audits.toml) (pinned commit 4d36dfd70187, SHA-256 `c57a1843c5b22c0a1ab12eb25944e3c2a4b5f98beecb529ed3c6fd3f0bd40fc9`)
- [mozilla](https://raw.githubusercontent.com/mozilla/supply-chain/b95be0fe1e184f0f23e4b54d6282c2d63ab2c7e3/audits.toml) (pinned commit b95be0fe1e18, SHA-256 `8f183097dd171a1152cc5c41ff4df36975286f7f36b07ad6d441e84c018813f5`)
- [zcash](https://raw.githubusercontent.com/zcash/rust-ecosystem/3e4ddf58c4a2396e9ef893c01ab7429f294b410c/supply-chain/audits.toml) (pinned commit 3e4ddf58c4a2, SHA-256 `5bfd14f56029f30a8d4d8e0e9ea3c266eb75c4f805951562e0e66d238f0fe48f`)

For reviewers: verify original criteria and applicable audit chains independently; do not add an audit merely to make CI pass. See [issue #4](https://github.com/eddyflores100-lang/cargo-buildpass/issues/4).
