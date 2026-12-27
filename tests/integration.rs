use cargo_buildpass::*;
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
fn fixture() -> Value {
    let root = if cfg!(windows) {
        "C:/workspace/project"
    } else {
        "/workspace/project"
    };
    json!({"version":1,"workspace_root":root,"workspace_members":["root"],
    "packages":[
      {"id":"root","name":"app","version":"0.1.0","source":null,"manifest_path":format!("{root}/Cargo.toml"),"rust_version":"1.85","targets":[{"kind":["lib"]}]},
      {"id":"dep","name":"helper","version":"1.0.0","source":"registry+https://github.com/rust-lang/crates.io-index","manifest_path":"/cache/helper/Cargo.toml","rust_version":null,"targets":[{"kind":["lib"]}]}
    ],"resolve":{"nodes":[{"id":"root","features":[],"deps":[{"name":"helper","pkg":"dep","dep_kinds":[{"kind":null,"target":null}]}]},{"id":"dep","features":[],"deps":[]}]}})
}
fn scope() -> Scope {
    Scope {
        project: "test-project".into(),
        target: "x86_64-unknown-linux-gnu".into(),
        toolchain: "rustc 1.101.0".into(),
        feature_selection: "default".into(),
    }
}
fn snapshot(v: &Value, lock: &[u8]) -> Envelope {
    capture(
        &serde_json::to_vec(v).unwrap(),
        lock,
        scope(),
        "fixture-rev".into(),
    )
    .unwrap()
}
fn base() -> Envelope {
    snapshot(&fixture(), b"lock")
}
fn invalid(v: Value) -> bool {
    capture(
        &serde_json::to_vec(&v).unwrap(),
        b"lock",
        scope(),
        "fixture".into(),
    )
    .is_err()
}
#[test]
fn captures_graph() {
    let e = base();
    assert_eq!(e.snapshot.packages.len(), 2);
    assert_eq!(
        e.snapshot
            .packages
            .values()
            .filter(|p| p.workspace_member)
            .count(),
        1
    );
    validate(&e).unwrap();
}
#[test]
fn unchanged() {
    assert_eq!(
        compare(&base(), &base()).unwrap().status,
        "inventory_unchanged"
    );
}
#[test]
fn lock_change() {
    let r = compare(&base(), &snapshot(&fixture(), b"other")).unwrap();
    assert!(r.lock_changed);
    assert_eq!(r.status, "review_required");
    assert!(gate(&r, None).is_err());
}
#[test]
fn feature_change() {
    let mut x = fixture();
    x["resolve"]["nodes"][1]["features"] = json!(["extra"]);
    let r = compare(&base(), &snapshot(&x, b"lock")).unwrap();
    assert_eq!(r.changes[0].fields, vec!["features"]);
}
#[test]
fn script_added() {
    let mut x = fixture();
    x["packages"][1]["targets"] = json!([{"kind":["lib"]},{"kind":["custom-build"]}]);
    let r = compare(&base(), &snapshot(&x, b"lock")).unwrap();
    assert!(r.changes[0].executable_target);
    assert_eq!(r.changes[0].fields, vec!["build_script"]);
}
#[test]
fn macro_added() {
    let mut x = fixture();
    x["packages"][1]["targets"] = json!([{"kind":["proc-macro"]}]);
    let r = compare(&base(), &snapshot(&x, b"lock")).unwrap();
    assert!(r.changes[0].executable_target);
    assert_eq!(r.changes[0].fields, vec!["proc_macro"]);
}
#[test]
fn version_change() {
    let mut x = fixture();
    x["packages"][1]["version"] = json!("1.1.0");
    let r = compare(&base(), &snapshot(&x, b"lock")).unwrap();
    assert!(r.changes.iter().any(|c| c.kind == "added"));
    assert!(r.changes.iter().any(|c| c.kind == "removed"));
}
#[test]
fn source_change() {
    let mut x = fixture();
    x["packages"][1]["source"] = json!("git+https://example.test/helper#abc");
    let r = compare(&base(), &snapshot(&x, b"lock")).unwrap();
    assert!(r.changes.iter().any(|c| c.kind == "added"));
}
#[test]
fn edge_target_change() {
    let mut x = fixture();
    x["resolve"]["nodes"][0]["deps"][0]["dep_kinds"][0]["target"] = json!("cfg(unix)");
    let r = compare(&base(), &snapshot(&x, b"lock")).unwrap();
    assert_eq!(r.changes[0].fields, vec!["dependencies"]);
}
#[test]
fn msrv_change() {
    let mut x = fixture();
    x["packages"][1]["rust_version"] = json!("1.99");
    let r = compare(&base(), &snapshot(&x, b"lock")).unwrap();
    assert_eq!(r.changes[0].fields, vec!["rust_version"]);
}
#[test]
fn scope_change() {
    let mut s = scope();
    s.target = "aarch64-apple-darwin".into();
    let b = capture(
        &serde_json::to_vec(&fixture()).unwrap(),
        b"lock",
        s,
        "rev".into(),
    )
    .unwrap();
    let r = compare(&base(), &b).unwrap();
    assert!(!r.scope_matches);
    assert!(gate(&r, None).is_err());
}
#[test]
fn matching_approval() {
    let r = compare(&base(), &snapshot(&fixture(), b"changed")).unwrap();
    let a = Approval {
        schema: 1,
        baseline: r.baseline.clone(),
        candidate: r.candidate.clone(),
        reviewer: "Reviewer".into(),
        rationale: "Reviewed exact change".into(),
    };
    assert_eq!(gate(&r, Some(&a)).unwrap(), "review_record_matches");
}
#[test]
fn wrong_approval() {
    let r = compare(&base(), &snapshot(&fixture(), b"changed")).unwrap();
    let a = Approval {
        schema: 1,
        baseline: r.baseline.clone(),
        candidate: r.baseline.clone(),
        reviewer: "Reviewer".into(),
        rationale: "Reviewed".into(),
    };
    assert!(gate(&r, Some(&a)).is_err());
}
#[test]
fn empty_reviewer() {
    let r = compare(&base(), &snapshot(&fixture(), b"changed")).unwrap();
    let a = Approval {
        schema: 1,
        baseline: r.baseline.clone(),
        candidate: r.candidate.clone(),
        reviewer: " ".into(),
        rationale: "Reviewed".into(),
    };
    assert!(gate(&r, Some(&a)).is_err());
}
#[test]
fn tamper_detected() {
    let mut e = base();
    e.snapshot.revision = "tampered".into();
    assert!(validate(&e).is_err());
}
#[test]
fn incomplete_resolution() {
    let mut x = fixture();
    x["resolve"] = Value::Null;
    assert!(invalid(x));
}
#[test]
fn missing_node() {
    let mut x = fixture();
    x["resolve"]["nodes"].as_array_mut().unwrap().pop();
    assert!(invalid(x));
}
#[test]
fn dangling_edge() {
    let mut x = fixture();
    x["resolve"]["nodes"][0]["deps"][0]["pkg"] = json!("absent");
    assert!(invalid(x));
}
#[test]
fn duplicate_node() {
    let mut x = fixture();
    let node = x["resolve"]["nodes"][0].clone();
    x["resolve"]["nodes"].as_array_mut().unwrap().push(node);
    assert!(invalid(x));
}
#[test]
fn duplicate_id() {
    let mut x = fixture();
    x["packages"][1]["id"] = json!("root");
    assert!(invalid(x));
}
#[test]
fn foreign_path() {
    let mut x = fixture();
    x["packages"][1]["source"] = Value::Null;
    assert!(invalid(x));
}
#[test]
fn malformed() {
    assert!(capture(b"not-json", b"lock", scope(), "rev".into()).is_err());
}
#[test]
fn version_mismatch() {
    let mut x = fixture();
    x["version"] = json!(2);
    assert!(invalid(x));
}
#[test]
fn target_path_normalization() {
    let mut x = fixture();
    let root = if cfg!(windows) {
        "C:/another/project"
    } else {
        "/another/project"
    };
    x["workspace_root"] = json!(root);
    x["packages"][0]["manifest_path"] = json!(format!("{root}/Cargo.toml"));
    let r = compare(&base(), &snapshot(&x, b"lock")).unwrap();
    assert_eq!(r.status, "inventory_unchanged");
}
#[test]
fn empty_lock() {
    assert!(
        capture(
            &serde_json::to_vec(&fixture()).unwrap(),
            b"",
            scope(),
            "rev".into()
        )
        .is_err()
    );
}
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "buildpass-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn write(&self, n: &str, b: &[u8]) -> String {
        let p = self.0.join(n);
        fs::write(&p, b).unwrap();
        p.to_str().unwrap().into()
    }
    fn snap(&self, n: &str, e: &Envelope) -> String {
        self.write(n, &serde_json::to_vec(e).unwrap())
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_cargo-buildpass"))
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn cli_snapshot_inspect() {
    let t = Temp::new();
    let m = t.write("meta", &serde_json::to_vec(&fixture()).unwrap());
    let l = t.write("lock", b"lock");
    let o = cli(&[
        "buildpass",
        "snapshot",
        &m,
        &l,
        "test-project",
        "linux",
        "stable",
        "default",
        "rev",
    ]);
    assert!(o.status.success());
    let p = t.write("snapshot", &o.stdout);
    let i = cli(&["inspect", &p]);
    assert!(i.status.success());
    let v: Value = serde_json::from_slice(&i.stdout).unwrap();
    assert_eq!(v["packages"], 2);
}
#[test]
fn cli_gate_blocks_changes() {
    let t = Temp::new();
    let a = t.snap("a", &base());
    let b = t.snap("b", &snapshot(&fixture(), b"changed"));
    assert_eq!(cli(&["gate", &a, &b]).status.code(), Some(2));
}
#[test]
fn cli_gate_unchanged() {
    let t = Temp::new();
    let a = t.snap("a", &base());
    assert!(cli(&["gate", &a, &a]).status.success());
}
#[test]
fn cli_bad_inputs() {
    let t = Temp::new();
    let a = t.write("bad", b"no");
    assert_eq!(cli(&["inspect", &a]).status.code(), Some(1));
    assert_eq!(cli(&["gate"]).status.code(), Some(1));
}
#[test]
fn cli_diff_json() {
    let t = Temp::new();
    let a = t.snap("a", &base());
    let b = t.snap("b", &snapshot(&fixture(), b"changed"));
    let r = cli(&["diff", &a, &b]);
    assert!(r.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&r.stdout).unwrap()["status"],
        "review_required"
    );
}
#[test]
fn cli_evidence_roundtrip() {
    let t = Temp::new();
    let a = t.snap("a", &base());
    let artifact = t.write("result", b"example output");
    let o = cli(&["evidence", &a, "test-tool", "1", "unknown", &artifact]);
    assert!(o.status.success());
    let receipt = t.write("receipt", &o.stdout);
    let v = cli(&["verify-evidence", &a, &receipt, &artifact]);
    assert!(v.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&v.stdout).unwrap()["status"],
        "bytes_match_record"
    );
}
#[test]
fn cli_evidence_tamper() {
    let t = Temp::new();
    let a = t.snap("a", &base());
    let artifact = t.write("result", b"original");
    let o = cli(&["evidence", &a, "test-tool", "1", "passed", &artifact]);
    assert!(o.status.success());
    let receipt = t.write("receipt", &o.stdout);
    let artifact = t.write("result", b"tampered");
    assert_eq!(
        cli(&["verify-evidence", &a, &receipt, &artifact])
            .status
            .code(),
        Some(1)
    );
}
#[test]
fn cli_evidence_wrong_scope() {
    let t = Temp::new();
    let a = t.snap("a", &base());
    let b = t.snap("b", &snapshot(&fixture(), b"changed"));
    let artifact = t.write("result", b"original");
    let o = cli(&["evidence", &a, "test-tool", "1", "passed", &artifact]);
    assert!(o.status.success());
    let receipt = t.write("receipt", &o.stdout);
    assert_eq!(
        cli(&["verify-evidence", &b, &receipt, &artifact])
            .status
            .code(),
        Some(1)
    );
}
#[test]
fn cli_evidence_invalid_status() {
    let t = Temp::new();
    let a = t.snap("a", &base());
    let artifact = t.write("result", b"output");
    assert_eq!(
        cli(&["evidence", &a, "tool", "1", "safe", &artifact])
            .status
            .code(),
        Some(1)
    );
}
#[test]
fn project_mismatch() {
    let a = base();
    let mut s = scope();
    s.project = "other-project".into();
    let b = capture(
        &serde_json::to_vec(&fixture()).unwrap(),
        b"lock",
        s,
        "rev".into(),
    )
    .unwrap();
    assert_eq!(compare(&a, &b).unwrap().status, "scope_mismatch");
}
