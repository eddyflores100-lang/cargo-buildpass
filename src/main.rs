use cargo_buildpass::{Approval, Envelope, Scope, capture, compare, gate, validate};
use std::{
    env,
    fs::File,
    io::{Read, Write},
    path::Path,
    process::ExitCode,
};
const MAX_INPUT: u64 = 64 * 1024 * 1024;
const HELP: &str = concat!("Cargo BuildPass ", env!("CARGO_PKG_VERSION"), "\nUsage:
  cargo buildpass snapshot METADATA.json Cargo.lock PROJECT TARGET TOOLCHAIN FEATURES REVISION
  cargo buildpass inspect SNAPSHOT.json
  cargo buildpass diff BASE.json CANDIDATE.json
  cargo buildpass gate BASE.json CANDIDATE.json [APPROVAL.json]
  cargo buildpass evidence SNAPSHOT.json TOOL VERSION STATUS ARTIFACT
  cargo buildpass verify-evidence SNAPSHOT.json EVIDENCE.json ARTIFACT
  cargo buildpass source ROOT TRACKED-PATHS.json
  cargo buildpass source-id SOURCE.json
  cargo buildpass verify-source ROOT SOURCE.json
  cargo buildpass policy-id POLICY.json
  cargo buildpass request-id REQUEST.json
  cargo buildpass public-key PRIVATE-SEED.hex
  cargo buildpass sign-claim CLAIM.json PRIVATE-SEED.hex
  cargo buildpass admit POLICY.json INPUT.json ARTIFACT-DIRECTORY UNIX-TIME [markdown]
Outputs JSON to stdout. Exit 0: command succeeded; 2: review required/mismatched scope; 1: invalid input.
Inventory and externally recorded evidence are NOT proof of safety.");
fn read(path: &str) -> Result<Vec<u8>, String> {
    let m = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if m.len() > MAX_INPUT {
        return Err("input exceeds 64 MiB".into());
    }
    if !m.is_file() {
        return Err("regular input file required".into());
    }
    let f = File::open(Path::new(path)).map_err(|e| format!("{path}: {e}"))?;
    if !f.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("regular input file required".into());
    }
    let mut b = Vec::new();
    f.take(MAX_INPUT + 1)
        .read_to_end(&mut b)
        .map_err(|e| e.to_string())?;
    if b.len() as u64 > MAX_INPUT {
        return Err("input exceeds 64 MiB".into());
    }
    Ok(b)
}
fn json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    cargo_buildpass::strict_json::parse(&read(path)?).map_err(|e| format!("{path}: {e}"))
}
fn output<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value).map_err(|e| e.to_string())?;
    writeln!(out).map_err(|e| e.to_string())
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    schema: u32,
    snapshot_sha256: String,
    tool: String,
    version: String,
    declared_status: String,
    artifact_sha256: String,
}
fn evidence_fields(e: &Evidence) -> Result<(), String> {
    if e.schema != 1
        || !["passed", "failed", "not_run", "unknown"].contains(&e.declared_status.as_str())
        || [&e.tool, &e.version]
            .iter()
            .any(|v| v.trim().is_empty() || v.chars().any(char::is_control))
    {
        return Err("invalid evidence fields".into());
    }
    Ok(())
}
fn run(mut args: Vec<String>) -> Result<u8, String> {
    if args.first().is_some_and(|a| a == "buildpass") {
        args.remove(0);
    }
    match args.as_slice() {
        [] => {
            println!("{HELP}");
            Ok(0)
        }
        [h] if h == "--help" || h == "-h" => {
            println!("{HELP}");
            Ok(0)
        }
        [h] if h == "--version" => {
            println!("cargo-buildpass {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        [c, m, l, project, t, tc, f, r] if c == "snapshot" => {
            let e = capture(
                &read(m)?,
                &read(l)?,
                Scope {
                    project: project.clone(),
                    target: t.clone(),
                    toolchain: tc.clone(),
                    feature_selection: f.clone(),
                },
                r.clone(),
            )?;
            output(&e)?;
            Ok(0)
        }
        [c, p] if c == "inspect" => {
            let e: Envelope = json(p)?;
            validate(&e)?;
            let pkgs = e.snapshot.packages.values();
            output(
                &serde_json::json!({"snapshot_sha256":e.sha256,"scope":e.snapshot.scope,"packages":e.snapshot.packages.len(),"custom_build_targets":pkgs.clone().filter(|p|p.build_script).map(|p| [p.name.as_str(),p.version.as_str()]).collect::<Vec<_>>(),"proc_macro_targets":pkgs.clone().filter(|p|p.proc_macro).map(|p| [p.name.as_str(),p.version.as_str()]).collect::<Vec<_>>(),"workspace_members":pkgs.filter(|p|p.workspace_member).count(),"status":"inventory_only"}),
            )?;
            Ok(0)
        }
        [c, a, b] if c == "diff" => {
            let r = compare(&json(a)?, &json(b)?)?;
            output(&r)?;
            Ok(0)
        }
        [c, a, b, ..] if c == "gate" && args.len() <= 4 => {
            let r = compare(&json(a)?, &json(b)?)?;
            let approval: Option<Approval> = args.get(3).map(|p| json(p)).transpose()?;
            match gate(&r, approval.as_ref()) {
                Ok(status) => {
                    output(&serde_json::json!({"status":status,"report":r}))?;
                    Ok(0)
                }
                Err(reason) => {
                    output(&serde_json::json!({"status":"blocked","reason":reason,"report":r}))?;
                    Ok(2)
                }
            }
        }
        [c, p, t, v, s, a] if c == "evidence" => {
            let snap: Envelope = json(p)?;
            validate(&snap)?;
            let e = Evidence {
                schema: 1,
                snapshot_sha256: snap.sha256,
                tool: t.clone(),
                version: v.clone(),
                declared_status: s.clone(),
                artifact_sha256: cargo_buildpass::digest(&read(a)?),
            };
            evidence_fields(&e)?;
            output(&e)?;
            Ok(0)
        }
        [c, p, e, a] if c == "verify-evidence" => {
            let snap: Envelope = json(p)?;
            validate(&snap)?;
            let ev: Evidence = json(e)?;
            evidence_fields(&ev)?;
            if ev.snapshot_sha256 != snap.sha256
                || ev.artifact_sha256 != cargo_buildpass::digest(&read(a)?)
            {
                return Err("evidence digest or scope mismatch".into());
            }
            output(
                &serde_json::json!({"status":"bytes_match_record","evidence":ev,"warning":"Declared result is unverified; this does not authenticate the producer or prove execution."}),
            )?;
            Ok(0)
        }
        [c, root, paths] if c == "source" => {
            let r = cargo_buildpass::admission::record_source(
                Path::new(root),
                &json::<Vec<String>>(paths)?,
            )?;
            output(&r)?;
            Ok(0)
        }
        [c, root, p] if c == "verify-source" => {
            let expected: cargo_buildpass::admission::SourceRecord = json(p)?;
            let paths = expected.files.keys().cloned().collect::<Vec<_>>();
            expected.fingerprint()?;
            let actual = cargo_buildpass::admission::record_source(Path::new(root), &paths)?;
            if actual != expected {
                return Err("source bytes do not match record".into());
            }
            output(
                &serde_json::json!({"status":"listed_source_bytes_match","sha256":actual.fingerprint()?,"warning":"does not establish completeness or revision authenticity"}),
            )?;
            Ok(0)
        }
        [c, p] if c == "source-id" => {
            let r: cargo_buildpass::admission::SourceRecord = json(p)?;
            output(&r.fingerprint()?)?;
            Ok(0)
        }
        [c, p] if c == "policy-id" => {
            let r: cargo_buildpass::admission::Policy = json(p)?;
            output(&r.fingerprint()?)?;
            Ok(0)
        }
        [c, p] if c == "request-id" => {
            let r: cargo_buildpass::admission::Request = json(p)?;
            output(&r.fingerprint()?)?;
            Ok(0)
        }
        [c, p] if c == "public-key" => {
            let seed = read_seed(p)?;
            output(&hex::encode(
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes(),
            ))?;
            Ok(0)
        }
        [c, claim, p] if c == "sign-claim" => {
            let seed = read_seed(p)?;
            output(&cargo_buildpass::admission::sign(json(claim)?, &seed)?)?;
            Ok(0)
        }
        [c, p, i, dir, now, ..]
            if c == "admit" && (args.len() == 5 || (args.len() == 6 && args[5] == "markdown")) =>
        {
            let policy: cargo_buildpass::admission::Policy = json(p)?;
            let input: cargo_buildpass::admission::AdmissionInput = json(i)?;
            let now = now
                .parse::<u64>()
                .map_err(|_| "invalid trusted Unix time")?;
            let paths = cargo_buildpass::admission::evidence_paths(&input, &policy, now)?;
            let artifacts = if paths.is_empty() {
                std::collections::BTreeMap::new()
            } else {
                cargo_buildpass::admission::record_source(Path::new(dir), &paths)?.files
            };
            let d = cargo_buildpass::admission::decide(&input, &policy, now, &artifacts)?;
            let blocked = d.status == "blocked";
            if args.len() == 6 {
                println!(
                    "# Cargo BuildPass admission\n\n**Status:** {}\n\n- Source changed: {}\n- Graph/lock changes: {}\n- Verified tool records: {}\n- Signed review: {}\n- Missing/failed checks: {}\n\n{}",
                    d.status,
                    d.source_changed,
                    d.graph_changes,
                    d.verified_tools,
                    d.verified_approval,
                    d.missing.len(),
                    d.caveat
                );
                for m in &d.missing {
                    println!(
                        "- {}",
                        m.chars()
                            .map(|c| if c.is_ascii_alphanumeric() || " -_:.".contains(c) {
                                c
                            } else {
                                '?'
                            })
                            .collect::<String>()
                    );
                }
            } else {
                output(&d)?;
            }
            Ok(if blocked { 2 } else { 0 })
        }
        _ => Err("invalid arguments; use --help".into()),
    }
}
fn read_seed(path: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    let m = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !m.is_file() || m.len() > 256 {
        return Err("private seed must be a small regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o077 != 0 {
            return Err("private seed must be owner-only".into());
        }
    }
    let raw = zeroize::Zeroizing::new(read(path)?);
    let text = std::str::from_utf8(&raw).map_err(|_| "seed must be hex")?;
    let decoded =
        zeroize::Zeroizing::new(hex::decode(text.trim()).map_err(|_| "seed must be hex")?);
    let seed = <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| "seed must be 32 bytes")?;
    Ok(zeroize::Zeroizing::new(seed))
}
fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("buildpass: {}", e.escape_debug());
            ExitCode::from(1)
        }
    }
}
