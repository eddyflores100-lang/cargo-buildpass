use cargo_buildpass::{Scope, admission::*, capture, digest};
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
const REVIEW: [u8; 32] = [7; 32];
const ATTEST: [u8; 32] = [8; 32];
const NOW: u64 = 1000;
fn key(seed: &[u8; 32], role: &str) -> TrustedKey {
    TrustedKey {
        public_key: hex::encode(SigningKey::from_bytes(seed).verifying_key().to_bytes()),
        role: role.into(),
        valid_from: 1,
        valid_until: 10_000,
        revoked: false,
    }
}
fn target(n: &str) -> Target {
    Target {
        target: n.into(),
        toolchain: "rust".into(),
        feature_selection: "default".into(),
    }
}
fn source(b: &[u8]) -> SourceRecord {
    SourceRecord {
        schema: 2,
        files: BTreeMap::from([
            ("Cargo.toml".into(), digest(b"manifest")),
            ("Cargo.lock".into(), digest(b"lock")),
            ("src/lib.rs".into(), digest(b)),
        ]),
    }
}
fn row(t: &Target) -> MatrixRow {
    let root = if cfg!(windows) {
        "C:/workspace/demo"
    } else {
        "/workspace/demo"
    };
    let m = json!({"version":1,"workspace_root":root,"workspace_members":["a"],"packages":[{"id":"a","name":"app","version":"1","source":null,"manifest_path":format!("{root}/Cargo.toml"),"rust_version":null,"targets":[{"kind":["lib"]}]}],"resolve":{"nodes":[{"id":"a","features":[],"deps":[]}]}});
    let s = Scope {
        project: "demo".into(),
        target: t.target.clone(),
        toolchain: t.toolchain.clone(),
        feature_selection: t.feature_selection.clone(),
    };
    let b = serde_json::to_vec(&m).unwrap();
    MatrixRow {
        base: capture(&b, b"lock", s.clone(), "base".into()).unwrap(),
        candidate: capture(&b, b"lock", s, "head".into()).unwrap(),
    }
}
fn setup() -> (Policy, AdmissionInput, BTreeMap<String, String>) {
    let t = target("linux");
    let p = Policy {
        schema: 2,
        project: "demo".into(),
        required_targets: BTreeSet::from([t.clone()]),
        required_tools: BTreeMap::from([("cargo-deny".into(), "1".into())]),
        keys: BTreeMap::from([
            ("review".into(), key(&REVIEW, "reviewer")),
            ("ci".into(), key(&ATTEST, "attestor")),
        ]),
        max_age_seconds: 500,
    };
    let request = Request {
        schema: 2,
        project: "demo".into(),
        base_revision: "base".into(),
        candidate_revision: "head".into(),
        base_source: source(b"old"),
        candidate_source: source(b"new"),
        rows: vec![row(&t)],
    };
    let input = AdmissionInput {
        request,
        approvals: vec![],
        evidence: vec![],
    };
    (
        p,
        input,
        BTreeMap::from([("deny.log".into(), digest(b"tool output"))]),
    )
}
fn claim(p: &Policy, i: &AdmissionInput, tool: bool) -> Claim {
    Claim {
        schema: 2,
        kind: if tool { "tool" } else { "approval" }.into(),
        policy_sha256: p.fingerprint().unwrap(),
        request_sha256: i.request.fingerprint().unwrap(),
        key_id: if tool { "ci" } else { "review" }.into(),
        issued_at: 900,
        expires_at: 1100,
        rationale: "fixture".into(),
        target: tool.then(|| target("linux")),
        tool: tool.then(|| "cargo-deny".into()),
        tool_version: tool.then(|| "1".into()),
        artifact_sha256: tool.then(|| digest(b"tool output")),
        outcome: tool.then(|| "passed".into()),
    }
}
fn approved() -> (Policy, AdmissionInput, BTreeMap<String, String>) {
    let (p, mut i, a) = setup();
    i.approvals
        .push(sign(claim(&p, &i, false), &REVIEW).unwrap());
    i.evidence.push(ToolArtifact {
        record: sign(claim(&p, &i, true), &ATTEST).unwrap(),
        artifact_path: "deny.log".into(),
    });
    (p, i, a)
}
#[test]
fn accepts_exact_signed_matrix() {
    let (p, i, a) = approved();
    let d = decide(&i, &p, NOW, &a).unwrap();
    assert_eq!(d.status, "policy_evidence_satisfied");
    assert!(d.source_changed && d.verified_approval);
    assert_eq!(d.verified_tools, 1);
}
#[test]
fn source_only_change_needs_review() {
    let (p, i, a) = setup();
    let d = decide(&i, &p, NOW, &a).unwrap();
    assert_eq!(d.graph_changes, 0);
    assert!(d.source_changed);
    assert!(d.missing.contains(&"signed review".into()));
}
#[test]
fn missing_tool_blocks() {
    let (p, mut i, a) = approved();
    i.evidence.clear();
    assert_eq!(decide(&i, &p, NOW, &a).unwrap().status, "blocked");
}
#[test]
fn missing_target_blocks() {
    let (mut p, mut i, a) = setup();
    p.required_targets.insert(target("windows"));
    i.approvals
        .push(sign(claim(&p, &i, false), &REVIEW).unwrap());
    i.evidence.push(ToolArtifact {
        record: sign(claim(&p, &i, true), &ATTEST).unwrap(),
        artifact_path: "deny.log".into(),
    });
    let d = decide(&i, &p, NOW, &a).unwrap();
    assert_eq!(d.status, "blocked");
    assert!(d.missing.iter().any(|s| s.starts_with("matrix:")));
}
#[test]
fn bad_sig() {
    let (p, mut i, a) = approved();
    i.approvals[0].signature = "00".repeat(64);
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn tamper_claim() {
    let (p, mut i, a) = approved();
    i.approvals[0].claim.rationale = "modified".into();
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn wrong_key() {
    let (p, mut i, a) = approved();
    i.approvals[0] = sign(claim(&p, &i, false), &ATTEST).unwrap();
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn expired() {
    let (p, i, a) = approved();
    assert!(decide(&i, &p, 1100, &a).is_err());
}
#[test]
fn future_claim() {
    let (p, i, a) = approved();
    assert!(decide(&i, &p, 899, &a).is_err());
}
#[test]
fn revoked() {
    let (mut p, mut i, a) = setup();
    p.keys.get_mut("review").unwrap().revoked = true;
    i.approvals
        .push(sign(claim(&p, &i, false), &REVIEW).unwrap());
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn policy_changed() {
    let (mut p, i, a) = approved();
    p.max_age_seconds = 400;
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn source_changed_after_signing() {
    let (p, mut i, a) = approved();
    i.request.candidate_source = source(b"tampered");
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn lock_mismatch() {
    let (p, mut i, a) = approved();
    i.request
        .candidate_source
        .files
        .insert("Cargo.lock".into(), digest(b"wrong"));
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn tampered_artifact() {
    let (p, i, mut a) = approved();
    a.insert("deny.log".into(), digest(b"tampered"));
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn unexpected_tool_version() {
    let (p, mut i, a) = setup();
    let mut c = claim(&p, &i, true);
    c.tool_version = Some("wrong".into());
    i.evidence.push(ToolArtifact {
        record: sign(c, &ATTEST).unwrap(),
        artifact_path: "deny.log".into(),
    });
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn failed_tool_blocks() {
    let (p, mut i, a) = approved();
    let mut c = claim(&p, &i, true);
    c.outcome = Some("failed".into());
    i.evidence[0].record = sign(c, &ATTEST).unwrap();
    assert_eq!(decide(&i, &p, NOW, &a).unwrap().status, "blocked");
}
#[test]
fn not_run_blocks() {
    let (p, mut i, a) = approved();
    let mut c = claim(&p, &i, true);
    c.outcome = Some("not_run".into());
    i.evidence[0].record = sign(c, &ATTEST).unwrap();
    assert_eq!(decide(&i, &p, NOW, &a).unwrap().status, "blocked");
}
#[test]
fn duplicate_matrix() {
    let (_, mut i, _) = setup();
    i.request.rows.push(i.request.rows[0].clone());
    assert!(i.request.fingerprint().is_err());
}
#[test]
fn duplicate_tool() {
    let (p, mut i, a) = approved();
    i.evidence.push(ToolArtifact {
        record: i.evidence[0].record.clone(),
        artifact_path: "deny.log".into(),
    });
    assert!(decide(&i, &p, NOW, &a).is_err());
}
#[test]
fn duplicate_public_key() {
    let (mut p, _, _) = setup();
    p.keys.insert("copy".into(), p.keys["review"].clone());
    assert!(p.fingerprint().is_err());
}
#[test]
fn role_separation() {
    let (p, mut i, a) = setup();
    let mut c = claim(&p, &i, false);
    c.key_id = "ci".into();
    i.approvals.push(sign(c, &ATTEST).unwrap());
    assert!(decide(&i, &p, NOW, &a).is_err());
}
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "buildpass-v2-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn real_source_fingerprint() {
    let t = Temp::new();
    fs::write(t.0.join("code.rs"), b"a").unwrap();
    let a = record_source(&t.0, &["code.rs".into()]).unwrap();
    fs::write(t.0.join("code.rs"), b"b").unwrap();
    let b = record_source(&t.0, &["code.rs".into()]).unwrap();
    assert_ne!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
}
#[test]
fn rejects_traversal() {
    let t = Temp::new();
    assert!(record_source(&t.0, &["../secret".into()]).is_err());
}
#[test]
fn rejects_duplicate_path() {
    let t = Temp::new();
    fs::write(t.0.join("code.rs"), b"a").unwrap();
    assert!(record_source(&t.0, &["code.rs".into(), "code.rs".into()]).is_err());
}
#[cfg(unix)]
#[test]
fn rejects_symlink() {
    let t = Temp::new();
    fs::write(t.0.join("real"), b"a").unwrap();
    std::os::unix::fs::symlink(t.0.join("real"), t.0.join("link")).unwrap();
    assert!(record_source(&t.0, &["link".into()]).is_err());
}
#[test]
fn cli_signed_admission() {
    let (p, i, _) = approved();
    let t = Temp::new();
    fs::write(t.0.join("policy.json"), serde_json::to_vec(&p).unwrap()).unwrap();
    fs::write(t.0.join("input.json"), serde_json::to_vec(&i).unwrap()).unwrap();
    fs::write(t.0.join("deny.log"), b"tool output").unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_cargo-buildpass"))
        .arg("admit")
        .arg(t.0.join("policy.json"))
        .arg(t.0.join("input.json"))
        .arg(&t.0)
        .arg("1000")
        .arg("markdown")
        .output()
        .unwrap();
    assert!(o.status.success());
    assert!(
        String::from_utf8(o.stdout)
            .unwrap()
            .contains("policy_evidence_satisfied")
    );
}
#[test]
fn weak_key_rejected_by_policy() {
    let (mut p, _, _) = setup();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    p.keys.get_mut("review").unwrap().public_key = hex::encode(identity);
    assert!(p.fingerprint().is_err());
}
#[test]
fn invalid_signature_preflight_rejects_before_reads() {
    let (p, mut i, _) = approved();
    i.evidence[0].record.signature = "00".repeat(64);
    assert!(evidence_paths(&i, &p, NOW).is_err());
}
#[test]
fn signed_evidence_path_traversal_refused() {
    let (p, mut i, _) = approved();
    i.evidence[0].artifact_path = "../outside".into();
    assert!(evidence_paths(&i, &p, NOW).is_err());
}
#[test]
fn valid_preflight_returns_relative_path() {
    let (p, i, _) = approved();
    assert_eq!(evidence_paths(&i, &p, NOW).unwrap(), vec!["deny.log"]);
}
