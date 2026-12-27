# Validation — 2026-12-27

Environment: Linux x86-64, rustc 1.101.0 (4fe83d837 2026-12-22).
Cargo offline with checked-in lockfile; dependencies cached.

- 35 tests × 3 independent invocations: 105 passing executions.
- Includes CLI invocation, malformed/incomplete graphs, target/project scope,
  source and version changes, build scripts, proc macros, features, MSRV,
  dependency edge target changes, exact approval matching, tampering,
  artifact mismatch and evidence snapshot mismatch. See tests/integration.rs.
- Formatting, Clippy with warnings denied, and release compilation passed.
- Real UTA Effect Check Cargo metadata: 41 packages, 9 custom-build targets,
  2 proc-macro targets. These are targets present in metadata, not a claim
  that all were executed.
- Real self-inventory: 22 packages, 7 custom-build targets, 1 proc-macro target.
- Real manifest-only experiment (examples/real-delta.sh): enabling serde rc
  changed resolved features on serde and serde_core. Lockfile bytes remained
  unchanged. The diff required review and gate exited 2.
- No analyzed project's build script was run by BuildPass. The trusted
  BuildPass compiler build itself naturally executed its own dependencies.

The evidence directory includes the actual JSON outputs and test logs.
Local workspace paths in logs are replaced with [workspace] for portability.
No tests on Windows or macOS and no external CI execution yet.

## 0.2.0 — 2026-12-27

- 61 Linux tests (35 original + 26 admission cases) pass three runs:
  183 passing test executions. Formatting, Clippy and release build pass.
- Real, locally generated Cargo metadata for two test-only checkouts: edit
  only a source comment, unchanged lock and graph. The source hash changed,
  the disposable review signature verified, and admission exited 2 because
  Windows/macOS and all three external tools were missing. See
  evidence/v02/real-source-matrix-blocked.json. This is not a production approval.
- cargo-deny/cargo-vet were unavailable locally; collector returned not_run,
  not passed. Installed gh lacked attestation subcommands. Adapter integration
  is documented, real external scans/attestation verification remain unrun.
- GitHub Actions is configured for Linux/Windows/macOS. Remote results must
  be read from GitHub; platform configuration is not platform validation.

### Security recheck (27 December 2026)

A real cargo-deny 0.22.3 scan of the first candidate detected
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620)
in curve25519-dalek 4.1.4. The advisory is specific to the AVX-512
backend; we did not assume it was harmless or suppress it. Updated
ed25519-dalek to 3.0.0 and curve25519-dalek to 5.1.1 (patched range).
All 61 tests passed three more times on the corrected lockfile; fmt,
Clippy, and release build passed. Subsequent real cargo-deny check with
the checked-in deny.toml returned exit 0: advisories, bans, licenses and
sources OK. Duplicate-version warnings are visible in the sanitized output.
This is not a comprehensive security certification.

Official cargo-deny, cargo-vet and gh release archives were SHA-256
verified before executing in a separate local tool directory. Cargo-vet
0.10.5 ran but returned error because the audit store was absent; no
exemptions or invented audit records were created. GitHub CLI 2.108.0
attestation invocation ran but required authentication; no verified
attestation exists. See evidence/v02/*-sanitized.json. Local pathname
redaction means the exported log bytes differ from the raw artifact;
the raw artifact digest is retained explicitly for reference, not as
an attestation of the exported file. GitHub CI must validate the new
commit again on all three OSes.

### Adversarial recheck

87 local tests passed in three rounds (261 passing executions).
The independent mutation corpus ran three times: 3,972 malformed
or cryptographic mutations rejected, with an OpenSSL signature
interoperability check in each run. The five originally reproduced
acceptances are now rejected. Source-manifest scale limit and timings
are in evidence/pentest/scale.json. Formatting, Clippy, release build
and the real cargo-deny audit were successful. Windows skips two
Unix-only regression cases; remote CI will verify platform status.
