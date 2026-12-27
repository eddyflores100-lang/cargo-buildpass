# CI integration

The same command works wherever a trusted runner receives verified immutable
metadata and lockfile artifacts for base and candidate.
```sh
set -eu
# BUILDPASS is a trusted, pinned binary, not built from the proposed revision.
# Inputs and approval path must come from a trusted collector / reviewer.
"$BUILDPASS" diff "$BASE_SNAPSHOT" "$HEAD_SNAPSHOT" > dependency-review.json
if [ -n "${REVIEW_RECORD:-}" ]; then
  "$BUILDPASS" gate "$BASE_SNAPSHOT" "$HEAD_SNAPSHOT" "$REVIEW_RECORD"
else
  "$BUILDPASS" gate "$BASE_SNAPSHOT" "$HEAD_SNAPSHOT"
fi
```
Store dependency-review.json as a CI artifact even when the gate fails.
Repeat for every supported target and feature configuration. For GitHub,
GitLab, or Forgejo, enforce the job through protected checks and configure the
trusted collector separately from untrusted PR jobs. Do not use
pull_request_target to execute PR code with secrets. Do not accept a gate
binary, approval, claimed revision or scope supplied by the untrusted PR
without independent verification. An incomplete matrix is not a complete pass.
This is a portable command example, not a turnkey hosted CI security guarantee.
