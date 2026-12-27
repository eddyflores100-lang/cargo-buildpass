#!/usr/bin/env python3
"""Collect an UNSIGNED external tool result. Use only in a trusted isolate.
No private keys, installation, shell, or arbitrary command strings."""
import argparse
import hashlib
import json
import pathlib
import subprocess
import tempfile

MAX = 16 * 1024 * 1024
def run(binary, args, cwd, timeout):
    with tempfile.TemporaryFile() as log:
        try:
            result = subprocess.run([str(binary), *args], cwd=cwd, stdout=log,
                                    stderr=subprocess.STDOUT, timeout=timeout, check=False)
            log.seek(0)
            raw = log.read(MAX + 1)
            if len(raw) > MAX:
                return {"exit_code": None, "output": "output exceeded limit", "truncated": True}
            return {"exit_code": result.returncode, "output": raw.decode("utf-8", "replace")}
        except (OSError, subprocess.TimeoutExpired) as error:
            return {"exit_code": None, "output": type(error).__name__}

def collect(args):
    binary = pathlib.Path(args.binary)
    if not binary.is_absolute():
        raise ValueError("trusted binary path must be absolute")
    cwd = pathlib.Path(args.cwd).resolve()
    prefix = {"cargo-deny": ["deny"], "cargo-vet": ["vet"], "gh-attestation": []}[args.tool]
    version = run(binary, [*prefix, "--version"], cwd, 15)
    # Exact full version stdout, not a substring match.
    actual_version = version["output"].strip()
    report = {"schema": 1, "tool": args.tool, "version": args.version,
              "version_result": version, "status": "not_run", "execution": None}
    if version["exit_code"] != 0 or actual_version != args.version:
        return report
    if args.tool == "cargo-deny":
        if not args.deny_config:
            raise ValueError("trusted deny configuration required")
        command = ["--config", str(pathlib.Path(args.deny_config).resolve()), "check"]
    elif args.tool == "cargo-vet":
        command = ["--locked"]
    else:
        # Online verification avoids the offline repository-name reuse ambiguity.
        if not all([args.artifact, args.repo, args.signer_workflow, args.signer_digest, args.source_digest]):
            raise ValueError("artifact, repo, signer workflow/digest and source digest required")
        command = ["attestation", "verify", str(pathlib.Path(args.artifact).resolve()),
                   "--repo", args.repo, "--signer-workflow", args.signer_workflow,
                   "--signer-digest", args.signer_digest, "--source-digest", args.source_digest,
                   "--deny-self-hosted-runners", "--format", "json"]
    result = run(binary, [*prefix, *command], cwd, 180)
    report["execution"] = result
    report["status"] = "passed" if result["exit_code"] == 0 else (
        "failed" if result["exit_code"] is not None else "unknown")
    if args.tool == "gh-attestation" and report["status"] == "passed":
        try:
            array = json.loads(result["output"])
            if not isinstance(array, list) or not array:
                report["status"] = "unknown"
        except ValueError:
            report["status"] = "unknown"
    return report

def main():
    p = argparse.ArgumentParser()
    p.add_argument("tool", choices=["cargo-deny", "cargo-vet", "gh-attestation"])
    p.add_argument("--binary", required=True, help="trusted Cargo binary for deny/vet, gh binary for attestations")
    p.add_argument("--version", required=True, help="exact output of trusted binary --version")
    p.add_argument("--cwd", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--deny-config")
    p.add_argument("--artifact")
    p.add_argument("--repo")
    p.add_argument("--signer-workflow")
    p.add_argument("--signer-digest")
    p.add_argument("--source-digest")
    a = p.parse_args()
    r = collect(a)
    raw = (json.dumps(r, indent=2, ensure_ascii=False)+"\n").encode()
    # Exclusive create prevents overwriting prior evidence.
    with open(a.output, "xb") as f:
        f.write(raw)
    print(json.dumps({"status": r["status"], "artifact_sha256": hashlib.sha256(raw).hexdigest(),
                      "warning": "unsigned collector output; authenticate the collector and scope"}))
    return 0 if r["status"] == "passed" else 2

if __name__ == "__main__":
    raise SystemExit(main())
