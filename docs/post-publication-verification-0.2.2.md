# Cargo BuildPass 0.2.2 — post-publication verification

**Date:** 2026-12-27 · **Author:** AliceLabs LLC (internal, AI-assisted).
Targets the exact public artifact, not an independent security certification.

## Artifact identity
- Registry: https://crates.io/crates/cargo-buildpass/0.2.2
- Published by: [Eddy-AliceLabs / eddyflores100-lang](https://github.com/eddyflores100-lang), 2026-12-27T22:19:02.980438Z.
- Source revision: [fa7ce87186ef832c7b1ad95eebe1cee2471641d3](https://github.com/eddyflores100-lang/cargo-buildpass/tree/fa7ce87186ef832c7b1ad95eebe1cee2471641d3).
- Registry download: https://static.crates.io/crates/cargo-buildpass/cargo-buildpass-0.2.2.crate
- SHA-256: `2037400a470ef53f5030e2a6f5a1a572c61abe9d603ad02874253e89db00e077` (43,723 bytes, 31 archive members).
- Fresh registry bytes match the registry API checksum and [released SHA256SUMS](https://github.com/eddyflores100-lang/cargo-buildpass/releases/download/v0.2.2/SHA256SUMS). Archive paths were checked before extraction; no links or traversal.
- Release provenance: [GitHub release](https://github.com/eddyflores100-lang/cargo-buildpass/releases/tag/v0.2.2), [original CI](https://github.com/eddyflores100-lang/cargo-buildpass/actions/runs/52177943691), [Rekor entry](https://search.sigstore.dev?logIndex=4604018029). This audit rechecked byte identity, not online signature attestation; the release workflow had verified attestation.
- MIT copyright AliceLabs LLC; no replacement, yanking or new publication.

## Repeated tests on a clean extraction
| Check | Result |
|---|---|
| Rust 1.101.0 Linux (87 tests × 3) | 261 executions passed |
| Rust 1.85.0 Linux (declared minimum version) | 87 tests passed |
| Synthetic mutation corpus × 3 | 3,972 cases rejected |
| Collector regression tests (mocked tooling, 11 × 3) | 33 passed |
| OpenSSL cross-check of fixture signature × 3 | match; altered signature refused |
| Rustfmt / Clippy with warnings denied / release build | passed |
| Cargo Deny 0.22.3, cached advisory database | advisories, bans, licenses, sources passed; duplicate-version warnings retained |
| Cargo Vet 0.10.5, actual shipped audit store | exit 255, 39 missing safe-to-deploy reviews |
| Cargo Vet, temporary peer experiment | exit 255, 8 covered, 31 missing; no policy adoption |

Mutation corpus per round: 1,024 altered signature bits, 120 truncated JSON, 120 invalid UTF-8, 60 trailing documents. These are repeated deterministic cases, not 3,972 distinct vulnerabilities.

Earlier preview-release workflow passed Linux, Windows and macOS on the exact release revision. This fresh local run was Linux only. The Rust 1.85.0 test was performed with a separate target directory.

## Dependency integrity inventory
All 39 locked registry archives matched their Cargo.lock checksums; all 1,628 files contained in those archives matched the extracted sources used for the build. This is **integrity**, not a full semantic audit of third-party code. The metadata lists 10 custom build targets and two proc-macro targets. Static inspection of the custom build entry points found compiler/toolchain and target probes and OUT_DIR generation; it did not establish safety of transitive calls, alternate platforms, wrappers or proc macros. No trust/exemption records added.

| Dependency | Version | Archive SHA-256 | Build | Macro | Peer candidate |
|---|---|---|---|---|---|
| block-buffer | 0.10.4 | `3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71` | — | — | covered |
| block-buffer | 0.12.3 | `43e7eabd7bc4da18c621ff9b7b3c6709f373bc4894616cdc37a72d4cf98b5e88` | — | — | missing |
| cfg-if | 1.0.5 | `4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600` | — | — | missing |
| cpufeatures | 0.2.17 | `59ed5838eebb26a2bb2e58f6d5b5316989ae9d08bab10e0e6d103e656d1b0280` | — | — | missing |
| cpufeatures | 0.3.2 | `792875f53bfca91efff5671af88fdc4e2522c9f2252002f23045316c3aaaba4f` | yes | — | missing |
| crypto-common | 0.1.7 | `78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a` | — | — | missing |
| crypto-common | 0.2.2 | `ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453` | — | — | missing |
| curve25519-dalek | 5.1.1 | `6c9d0676e79dd3ef3a892be92b0f85c903a7a26b8ddd51f6af3eee884bfcdb57` | yes | — | missing |
| curve25519-dalek-derive | 0.1.1 | `f46882e17999c6cc590af592290432be3bce0428cb0d5f8b6715e4dc7b383eb3` | — | yes | missing |
| digest | 0.10.7 | `9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292` | — | — | missing |
| digest | 0.11.3 | `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2` | — | — | missing |
| ed25519 | 3.0.0 | `29fcf32e6c73d1079f83ab4d782de2d81620346a5f38c6237a86a22f8368980a` | — | — | missing |
| ed25519-dalek | 3.0.0 | `6ebaa1a2bf1290ab3bfe5a7b771d050ebffab2711c19a81691c683a5144a25de` | — | — | missing |
| fiat-crypto | 0.3.0 | `64cd1e32ddd350061ae6edb1b082d7c54915b5c672c389143b9a63403a109f24` | — | — | covered |
| generic-array | 0.14.7 | `85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a` | yes | — | missing |
| hex | 0.4.3 | `7f24254aa9a54b5c858eaee2f5bccdb46aaf0e486a595ed5fd8f86ba55232a70` | — | — | covered |
| hybrid-array | 0.4.16 | `bddab54b28b8a2c2c8b5c976a5a325b3f166910cf5b0f64f0a415e9317072a89` | — | — | missing |
| itoa | 1.0.19 | `3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4` | — | — | missing |
| libc | 0.2.192 | `8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308` | yes | — | missing |
| memchr | 2.8.4 | `4566d79b1fa17cb1520b5ec00f8d8865b2121b8e2e27a6ebbac504f45d86eb36` | — | — | missing |
| proc-macro2 | 1.0.112 | `98498feb02bb59e43915480cf71e8e2f2fa2e787c29705f563aab7b4a7916263` | yes | — | missing |
| quote | 1.0.47 | `1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001` | yes | — | covered |
| rustc_version | 0.4.1 | `cfcb3a22ef46e85b45de6ee7e79d063319ebb6594faafcf1c225ea92ab6e9b92` | — | — | covered |
| semver | 1.0.28 | `8a7852d02fc848982e0c167ef163aaff9cd91dc640ba85e263cb1ce46fae51cd` | — | — | covered |
| serde | 1.0.230 | `8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9` | yes | — | missing |
| serde_core | 1.0.230 | `10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28` | yes | — | missing |
| serde_derive | 1.0.230 | `b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e` | — | yes | missing |
| serde_json | 1.0.157 | `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc` | yes | — | missing |
| sha2 | 0.10.9 | `a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283` | — | — | covered |
| sha2 | 0.11.0 | `446ba717509524cb3f22f17ecc096f10f4822d76ab5c0b9822c5f9c284e825f4` | — | — | missing |
| signature | 3.0.0 | `28d567dcbaf0049cb8ac2608a76cd95ff9e4412e1899d389ee400918ca7537f5` | — | — | missing |
| subtle | 2.6.1 | `13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292` | — | — | covered |
| syn | 2.0.119 | `872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297` | — | — | missing |
| syn | 3.0.10 | `4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79` | — | — | missing |
| typenum | 1.20.1 | `b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20` | — | — | missing |
| unicode-ident | 1.0.27 | `a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563` | — | — | missing |
| version_check | 0.9.5 | `0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a` | — | — | missing |
| zeroize | 1.9.2 | `85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa` | — | — | missing |
| zmij | 1.0.23 | `29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b` | yes | — | missing |

## Reproduce
Download and extract the official crate in an isolated environment after checking the hash.
The original crate includes tests and the fixture scripts. Run:

```sh
cargo fmt --all -- --check
cargo test --locked --offline --all-targets
cargo clippy --locked --offline --all-targets -- -D warnings
cargo build --release --locked --offline
python3 examples/pentest-local.py target/release/cargo-buildpass
python3 examples/test-collect-tool.py
CARGO_TARGET_DIR=target-msrv cargo +1.85.0 test --locked --offline --all-targets
cargo deny --locked --offline check
cargo vet --locked --frozen --no-registry-suggestions --no-minimize-exemptions
```

Offline commands require the exact locked dependency sources and advisory database to have been obtained beforehand. Peer experiment sources and scope are documented in [peer-audit-coverage.md](peer-audit-coverage.md). Reproducing the temporary store does **not** mean accepting it as policy.

## Open work and limitations
Do not treat the passing internal tests as independent review or approval for use with untrusted sources. The production audit store remains empty; the candidate coverage is not adopted. Independent reviewers are still invited through [issue #2](https://github.com/eddyflores100-lang/cargo-buildpass/issues/2), [#3](https://github.com/eddyflores100-lang/cargo-buildpass/issues/3) and [#4](https://github.com/eddyflores100-lang/cargo-buildpass/issues/4). The application verifies scoped signed claims and artifact hashes, not actual tool execution, full source collection or sandbox isolation. No Cargo Vet audits were issued on behalf of third parties.

