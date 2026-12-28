# Cargo BuildPass 0.2.2 — Cargo Vet dependency review, 2026-12-28 UTC

**Internal, AI-assisted review; not an independent audit, not a certification, and not an approved trust policy.** The immutable published registry artifact is unchanged. The released store has 39 missing audits. Nothing is added to its active supply-chain policy.

## Verified result

| Store | Covered | Missing | cargo-vet exit |
| --- | ---: | ---: | ---: |
| Published 0.2.2, unchanged | 0/39 | 39 | 255 |
| Previous explicit peer-record experiment | 8/39 | 31 | 255 |
| Four new internal candidate full reviews only | 4/39 | 35 | 255 |
| Prior peer records + four internal full reviews + three internal delta reviews | 15/39 | 24 | 255 |
| Expanded hypothetical peer store: above + four ACDP paths | 19/39 | 20 | 255 |

All experiments use cargo-vet 0.10.5 with --locked --frozen --no-registry-suggestions; no exemptions, wildcard audits, publisher trust, or weakened criteria. Internal candidates await human review. Peer experiments do not adopt trust.

Registry artifact: [0.2.2](https://crates.io/crates/cargo-buildpass/0.2.2), SHA-256 `2037400a470ef53f5030e2a6f5a1a572c61abe9d603ad02874253e89db00e077`. Previous [post-publication verification](post-publication-verification-0.2.2.md) verified all 39 dependency archive checksums and extracted source file equality.

## Internal candidate reviews

Full candidate reviews (not a blanket cryptographic review): cfg-if 1.0.5, crypto-common 0.1.7, signature 3.0.0, itoa 1.0.19. Target-specific and optional dependency limitations are recorded in draft audit entries. Each source archive checksum is checked.

Delta candidates (require the prior peer audit chain to be accepted): version_check 0.9.4 → 0.9.5 (149 diff lines; docs and manifest normalization, executable code unchanged); serde 1.0.228 → 1.0.230 (490 diff lines); serde_core 1.0.228 → 1.0.230 (417 diff lines). Serde changes remove old compiler feature workarounds, leave existing OUT_DIR/private.rs and fixed compiler version invocation, reborrow a visitor without changing reserve logic, and modernize formatting. No new unsafe code in these deltas. Serde derive is separately pending.

## Known upstream bug, independently reproduced internally

The exact **crypto-common 0.2.2** registry archive defines 128-bit array state serialization with 8-byte element sizes. The local fixture failed in three optimized runs (5 other checks passed each run). In an isolated copy, replacing U8 with U16 in that macro yielded six passing checks in all three rounds. This is already fixed upstream by [RustCrypto/traits #2471](https://github.com/RustCrypto/traits/pull/2471), merged July 3, 2026; credit belongs to the original author. Crates.io API showed 0.2.2 remains latest and is not yanked. No duplicate upstream PR, no new dependency release, no fork substitution. BuildPass does not call the affected array serialization path; its SHA-2 digest and Ed25519 verification paths are separate. This is a reproducible correctness defect, not an established exploitable vulnerability in BuildPass. Withhold this dependency from the hypothetical accepted set pending fix availability/review.

## Additional third-party material

Pinned [ACDP audit file](https://raw.githubusercontent.com/agentcontextdistributionprotocol/acdp-rs/3bd347870362dd40fb94871ff4458ca42cae1477/supply-chain/audits.toml), Git blob `33659a33b91f51745b342e6598eb059fd87ab2ca`, SHA-256 `57c5728f82f95fc7be2cd2153b8436c576d926834568cfbc1792e36a894a2471`. This is an AI-assisted audit from another project, not an independent certification of BuildPass. Eight candidate records matched exact locked target archive hashes; two additional entries lacked the target checksum in their note. The expanded hypothetical store adds only four paths: digest 0.11.3, ed25519 3.0.0, ed25519-dalek 2.2.0 → 3.0.0 (base record retained), typenum 1.20.1. The signature record overlaps our internal candidate. The crypto-common defective version is withheld; SHA2 0.11.0 and curve25519-dalek-derive are withheld pending platform/backend caveats. No trust policy change.

## Reproduction and scope

Six small harness tests, exact dependencies: cfg branch selection, key length boundaries, signature trait error propagation, integer formatting (331,072+ comparisons plus boundaries per run), and u64/u128 serialization. Original: 15 passed, 3 expected failed over three rounds; corrected isolated copy: 18/18. The delta harness adds five tests for compiler feature detection, atomics, CString/invalid input, sequence in-place deserialization and zeroization guard regions. Both Rust stable and 1.85.0 passed 15/15 each, 30/30 total. Zeroize remains pending because architecture-dependent optimization barriers require review beyond these host tests. No claims of Miri, constant-time proofs, full platform coverage of dependency internals, or human independent review.

## Per-version status

Lexical triage inventoried 509,388 Rust source lines across the 39 packages (excluding tests/benchmarks/examples) and 2,227 matching review sites; these are search hits, not bugs. The table identifies which path is covered by the *hypothetical* store, and what is still missing.

| Dependency | Version | Candidate coverage | Build / macro | Source lines | Review sites |
|---|---|---|---|---:|---:|
| block-buffer | 0.10.4 | prior peer candidate |  | 417 | 4 |
| block-buffer | 0.12.3 | pending |  | 799 | 26 |
| cfg-if | 1.0.5 | internal full candidate |  | 218 | 0 |
| cpufeatures | 0.2.17 | pending |  | 665 | 13 |
| cpufeatures | 0.3.2 | pending | build | 1246 | 17 |
| crypto-common | 0.1.7 | internal full candidate |  | 311 | 0 |
| crypto-common | 0.2.2 | pending |  | 853 | 1 |
| curve25519-dalek | 5.1.1 | pending | build | 36420 | 69 |
| curve25519-dalek-derive | 0.1.1 | pending |  / proc-macro | 466 | 6 |
| digest | 0.10.7 | pending |  | 2157 | 3 |
| digest | 0.11.3 | additional ACDP peer candidate |  | 2857 | 4 |
| ed25519 | 3.0.0 | additional ACDP peer candidate |  | 947 | 1 |
| ed25519-dalek | 3.0.0 | additional ACDP peer candidate |  | 3552 | 0 |
| fiat-crypto | 0.3.0 | prior peer candidate |  | 99806 | 0 |
| generic-array | 0.14.7 | pending | build | 2052 | 78 |
| hex | 0.4.3 | prior peer candidate |  | 686 | 0 |
| hybrid-array | 0.4.16 | pending |  | 3248 | 38 |
| itoa | 1.0.19 | internal full candidate |  | 494 | 16 |
| libc | 0.2.192 | pending | build | 134995 | 1113 |
| memchr | 2.8.4 | pending |  | 14562 | 345 |
| proc-macro2 | 1.0.112 | pending | build | 6350 | 12 |
| quote | 1.0.47 | prior peer candidate | build | 2734 | 3 |
| rustc_version | 0.4.1 | prior peer candidate |  | 424 | 3 |
| semver | 1.0.28 | prior peer candidate |  | 2117 | 47 |
| serde | 1.0.230 | internal delta + peer base | build | 17258 | 10 |
| serde_core | 1.0.230 | internal delta + peer base | build | 12083 | 9 |
| serde_derive | 1.0.230 | pending |  / proc-macro | 8973 | 1 |
| serde_json | 1.0.157 | pending | build | 18662 | 16 |
| sha2 | 0.10.9 | prior peer candidate |  | 2359 | 45 |
| sha2 | 0.11.0 | pending |  | 3151 | 78 |
| signature | 3.0.0 | internal full candidate |  | 798 | 1 |
| subtle | 2.6.1 | prior peer candidate |  | 1008 | 2 |
| syn | 2.0.119 | pending |  | 50120 | 71 |
| syn | 3.0.10 | pending |  | 51803 | 81 |
| typenum | 1.20.1 | additional ACDP peer candidate |  | 19354 | 0 |
| unicode-ident | 1.0.27 | pending |  | 976 | 2 |
| version_check | 0.9.5 | internal delta + peer base |  | 1242 | 6 |
| zeroize | 1.9.2 | pending |  | 1137 | 23 |
| zmij | 1.0.23 | pending | build | 2088 | 83 |

## Remaining work

Review all twenty outstanding versions. Highest priority: curve25519-dalek 5.1.1 and its generated target-feature code, the two cpufeatures versions, SHA2 0.11.0 and zeroize 1.9.2; then proc-macro2, syn (both versions), serde_derive and the JSON parser; separately bounded FFI, SIMD, buffers and generic-array dependencies. Review candidates against RustSec advisories, exact version and enabled features; do not certify or claim a green report while missing evidence. Keep the published package and active trust store unchanged pending reviewed approval.
