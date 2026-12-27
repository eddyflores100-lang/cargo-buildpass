#!/usr/bin/env python3
"""Collect an UNSIGNED external tool result. Use only in a trusted isolate.
No private keys, installation, shell, or arbitrary command strings."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import tomllib
import subprocess
import tempfile
import time

MAX = 16 * 1024 * 1024
def run(binary, args, cwd, timeout):
    # Bound stored output and time; tools are trusted, not sandboxed here.
    with tempfile.TemporaryFile() as log:
        try:
            with subprocess.Popen([str(binary), *args], cwd=cwd, stdout=log,
                                  stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL) as process:
                deadline = time.monotonic() + timeout
                while process.poll() is None:
                    if os.fstat(log.fileno()).st_size > MAX:
                        process.kill()
                        return {"exit_code": None, "output": "output exceeded limit", "truncated": True}
                    if time.monotonic() >= deadline:
                        process.kill()
                        return {"exit_code": None, "output": "TimeoutExpired"}
                    time.sleep(0.025)
                log.seek(0)
                raw = log.read(MAX + 1)
                if len(raw) > MAX:
                    return {"exit_code": None, "output": "output exceeded limit", "truncated": True}
                return {"exit_code": process.returncode,
                        "output": raw.decode("utf-8", "replace"),
                        "output_sha256": hashlib.sha256(raw).hexdigest()}
        except OSError as error:
            return {"exit_code": None, "output": type(error).__name__}


def sha256_file(path):
    h = hashlib.sha256()
    path = pathlib.Path(path)
    if not path.is_file():
        raise ValueError(f"not a regular file: {path.name}")
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def inputs(args, cwd, binary):
    result = {"binary": sha256_file(binary)}
    if args.tool in ("cargo-deny", "cargo-vet") and binary.name.lower() in ("cargo", "cargo.exe"):
        path = shutil.which(args.tool)
        if not path or not pathlib.Path(path).is_absolute():
            raise ValueError("cargo subcommand is not pinned to a trusted absolute PATH entry")
        result["cargo_subcommand"] = sha256_file(path)
    if args.tool in ("cargo-deny", "cargo-vet"):
        result["manifest"] = sha256_file(cwd / "Cargo.toml")
        result["lockfile"] = sha256_file(cwd / "Cargo.lock")
    if args.tool == "cargo-deny":
        if not args.deny_config:
            raise ValueError("trusted deny configuration required")
        result["deny-config"] = sha256_file(pathlib.Path(args.deny_config).resolve())
    elif args.tool == "cargo-vet":
        store = pathlib.Path(args.vet_store).resolve() if args.vet_store else cwd / "supply-chain"
        with (store / "config.toml").open("rb") as f:
            config = tomllib.load(f)
        if config.get("exemptions"):
            raise ValueError("vet store contains audit exemptions; remove via a real audit, not an automatic exemption")
        for name in ("config.toml", "audits.toml", "imports.lock"):
            result["vet:" + name] = sha256_file(store / name)
    else:
        if not all([args.artifact, args.repo, args.signer_workflow, args.signer_digest, args.source_digest]):
            raise ValueError("artifact, repo, signer workflow/digest and source digest required")
        for label in ("signer_digest", "source_digest"):
            if not re.fullmatch(r"[0-9a-f]{40}", getattr(args, label)):
                raise ValueError(f"{label} must be an exact lowercase Git commit SHA")
        result["artifact"] = sha256_file(pathlib.Path(args.artifact).resolve())
    return result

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
    try:
        report["input_sha256"] = inputs(args, cwd, binary)
    except (OSError, ValueError) as error:
        report["input_error"] = str(error)
        return report
    if args.tool == "cargo-deny":
        command = ["--manifest-path", str(cwd / "Cargo.toml"),
                   "--config", str(pathlib.Path(args.deny_config).resolve()),
                   "--frozen", "check"]
    elif args.tool == "cargo-vet":
        store = pathlib.Path(args.vet_store).resolve() if args.vet_store else cwd / "supply-chain"
        command = ["--manifest-path", str(cwd / "Cargo.toml"),
                   "--store-path", str(store), "--locked", "--frozen",
                   "--no-registry-suggestions", "--no-minimize-exemptions",
                   "--output-format", "json"]
    else:
        # Online verification avoids the offline repository-name reuse ambiguity.
        command = ["attestation", "verify", str(pathlib.Path(args.artifact).resolve()),
                   "--repo", args.repo, "--signer-workflow", args.signer_workflow,
                   "--signer-digest", args.signer_digest, "--source-digest", args.source_digest,
                   "--deny-self-hosted-runners", "--format", "json"]
        report["provenance_scope"] = {key: getattr(args, key) for key in
                                      ("repo", "signer_workflow", "signer_digest", "source_digest")}
    result = run(binary, [*prefix, *command], cwd, 180)
    report["execution"] = result
    report["status"] = "passed" if result["exit_code"] == 0 else (
        "failed" if result["exit_code"] is not None else "unknown")
    try:
        if inputs(args, cwd, binary) != report["input_sha256"]:
            report["status"] = "unknown"
            report["input_error"] = "inputs changed during collection"
    except (OSError, ValueError):
        report["status"] = "unknown"
        report["input_error"] = "input unavailable after collection"
    if args.tool == "gh-attestation" and report["status"] == "passed":
        try:
            array = json.loads(result["output"])
            if not isinstance(array, list) or not array or not all(
                isinstance(entry, dict) and isinstance(entry.get("attestation"), dict)
                and isinstance(entry.get("verificationResult"), dict)
                for entry in array
            ):
                report["status"] = "unknown"
        except ValueError:
            report["status"] = "unknown"
    return report

def main():
    p = argparse.ArgumentParser()
    p.add_argument("tool", choices=["cargo-deny", "cargo-vet", "gh-attestation"])
    p.add_argument("--binary", required=True, help="absolute trusted cargo-deny, Cargo binary for cargo-vet with pinned PATH, or gh for attestations")
    p.add_argument("--version", required=True, help="exact output of trusted binary --version")
    p.add_argument("--cwd", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--deny-config")
    p.add_argument("--vet-store", help="trusted Cargo Vet store; default is cwd/supply-chain")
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
