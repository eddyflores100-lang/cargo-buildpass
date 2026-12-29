# Cargo BuildPass 0.2.2 — npm distribution

AliceLabs LLC. Dependency-change review before compilation, for Rust projects.
This package distributes the exact native executables from the attested GitHub
v0.2.2 preview release. No install scripts, external downloads or compilation.
The executable is selected and its SHA-256 verified immediately before use.

Supported: Linux x86-64 (glibc), Windows x86-64 and macOS Apple Silicon.

```sh
npm exec --package cargo-buildpass@0.2.2 -- cargo-buildpass --version
cargo-buildpass --help
```

Source, installation and full technical documentation:
https://github.com/eddyflores100-lang/cargo-buildpass

Release: https://github.com/eddyflores100-lang/cargo-buildpass/releases/tag/v0.2.2
Source commit: fa7ce87186ef832c7b1ad95eebe1cee2471641d3
Official Rust distribution: https://crates.io/crates/cargo-buildpass/0.2.2

BuildPass is a dependency review and evidence tool, not a sandbox, malware
scanner, or security certification. Cargo Vet review coverage remains incomplete.
The manifest records source artifact checksums; these are not themselves new
npm provenance. Verify release provenance independently per repository docs.
