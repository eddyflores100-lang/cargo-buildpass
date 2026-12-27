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
