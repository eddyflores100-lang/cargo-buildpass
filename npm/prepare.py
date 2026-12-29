"""Reconstruct npm's native payload from the three verified v0.2.2 workflow artifact ZIPs."""
import hashlib, json, pathlib, sys, zipfile

root = pathlib.Path(__file__).resolve().parent
manifest = json.loads((root / "native/manifest.json").read_text())
source = pathlib.Path(sys.argv[1] if len(sys.argv) == 2 else ".").resolve()
assert len(sys.argv) <= 2, "usage: python prepare.py ARTIFACT_DIRECTORY"
platforms = {"linux-x64": "linux", "win32-x64": "windows", "darwin-arm64": "macos"}
for key, label in platforms.items():
    record = manifest["binaries"][key]
    archive = source / f"buildpass-{label}.zip"
    if hashlib.sha256(archive.read_bytes()).hexdigest() != record["artifact_sha256"]:
        raise ValueError(f"Artifact digest mismatch: {label}")
    with zipfile.ZipFile(archive) as payload:
        if payload.testzip() is not None:
            raise ValueError(f"Corrupt artifact: {label}")
        data = payload.read(record["source_asset"])
    if hashlib.sha256(data).hexdigest() != record["sha256"]:
        raise ValueError(f"Binary digest mismatch: {label}")
    output = root / record["file"]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)
    output.chmod(0o755)
    print(f"Verified {key}")
