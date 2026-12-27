use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub type Result<T> = std::result::Result<T, String>;
pub const SCHEMA: u32 = 1;
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn hash_json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_vec(value)
        .map(|b| digest(&b))
        .map_err(|e| e.to_string())
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn nonempty(s: &str, label: &str) -> Result<()> {
    if s.trim().is_empty() || s.chars().any(char::is_control) {
        Err(format!("invalid {label}"))
    } else {
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct Metadata {
    version: u32,
    workspace_root: String,
    workspace_members: Vec<String>,
    packages: Vec<RawPackage>,
    resolve: Option<Resolve>,
}
#[derive(Debug, Deserialize)]
struct RawPackage {
    id: String,
    name: String,
    version: String,
    source: Option<String>,
    manifest_path: String,
    rust_version: Option<String>,
    targets: Vec<Target>,
}
#[derive(Debug, Deserialize)]
struct Target {
    kind: Vec<String>,
}
#[derive(Debug, Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}
#[derive(Debug, Deserialize)]
struct Node {
    id: String,
    features: Vec<String>,
    deps: Vec<RawDep>,
}
#[derive(Debug, Deserialize)]
struct RawDep {
    name: String,
    pkg: String,
    dep_kinds: Vec<DepKind>,
}
#[derive(Debug, Clone, Serialize, Deserialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DepKind {
    pub kind: Option<String>,
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub alias: String,
    pub package: String,
    pub kinds: BTreeSet<DepKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub source: String,
    pub workspace_member: bool,
    pub build_script: bool,
    pub proc_macro: bool,
    pub rust_version: Option<String>,
    pub features: BTreeSet<String>,
    pub dependencies: BTreeSet<Edge>,
}
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub project: String,
    pub target: String,
    pub toolchain: String,
    pub feature_selection: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema: u32,
    pub revision: String,
    pub scope: Scope,
    pub lock_sha256: String,
    pub metadata_sha256: String,
    pub packages: BTreeMap<String, Package>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub sha256: String,
    pub snapshot: Snapshot,
}

fn package_key(p: &RawPackage, workspace: &Path) -> Result<(String, String)> {
    nonempty(&p.name, "package name")?;
    nonempty(&p.version, "package version")?;
    let source = match &p.source {
        Some(s) => {
            nonempty(s, "source")?;
            s.clone()
        }
        None => {
            let path = Path::new(&p.manifest_path);
            let rel = path
                .strip_prefix(workspace)
                .map_err(|_| format!("local dependency outside workspace: {}", p.name))?;
            if rel
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Err("unsafe relative manifest path".into());
            }
            format!(
                "path:{}",
                rel.to_str()
                    .ok_or("non-UTF8 manifest path")?
                    .replace('\\', "/")
            )
        }
    };
    let key = serde_json::to_string(&(&p.name, &p.version, &source)).map_err(|e| e.to_string())?;
    Ok((key, source))
}

pub fn capture(metadata: &[u8], lock: &[u8], scope: Scope, revision: String) -> Result<Envelope> {
    for (s, label) in [
        (&scope.project, "project"),
        (&scope.target, "target"),
        (&scope.toolchain, "toolchain"),
        (&scope.feature_selection, "feature selection"),
        (&revision, "revision"),
    ] {
        nonempty(s, label)?;
    }
    if lock.is_empty() {
        return Err("empty lockfile".into());
    }
    let m: Metadata = crate::strict_json::parse(metadata).map_err(|e| format!("metadata: {e}"))?;
    if m.version != 1 {
        return Err("unsupported Cargo metadata version".into());
    }
    let workspace = Path::new(&m.workspace_root);
    if !workspace.is_absolute() {
        return Err("workspace root must be absolute".into());
    }
    let resolve = m
        .resolve
        .ok_or("resolved metadata required; --no-deps unsupported")?;
    let mut ids = BTreeMap::new();
    let mut packages = BTreeMap::new();
    let members: BTreeSet<_> = m.workspace_members.into_iter().collect();
    let mut keys = BTreeSet::new();
    for p in &m.packages {
        let (key, source) = package_key(p, workspace)?;
        if !keys.insert(key.clone()) || ids.insert(p.id.clone(), (key, source, p)).is_some() {
            return Err("duplicate package identity".into());
        }
    }
    if !members.iter().all(|id| ids.contains_key(id)) {
        return Err("unknown workspace member".into());
    }
    let mut seen = BTreeSet::new();
    for n in resolve.nodes {
        if !seen.insert(n.id.clone()) {
            return Err("duplicate resolve node".into());
        }
        let (key, source, p) = ids.get(&n.id).ok_or("unknown resolved package")?;
        let mut dependencies = BTreeSet::new();
        for dep in n.deps {
            let (target, _, _) = ids.get(&dep.pkg).ok_or("unknown dependency package")?;
            if dep.dep_kinds.is_empty() {
                return Err("missing dependency kinds".into());
            }
            let edge = Edge {
                alias: dep.name,
                package: target.clone(),
                kinds: dep.dep_kinds.into_iter().collect(),
            };
            if !dependencies.insert(edge) {
                return Err("duplicate dependency edge".into());
            }
        }
        packages.insert(
            key.clone(),
            Package {
                name: p.name.clone(),
                version: p.version.clone(),
                source: source.clone(),
                workspace_member: members.contains(&p.id),
                build_script: p
                    .targets
                    .iter()
                    .any(|t| t.kind.iter().any(|k| k == "custom-build")),
                proc_macro: p
                    .targets
                    .iter()
                    .any(|t| t.kind.iter().any(|k| k == "proc-macro")),
                rust_version: p.rust_version.clone(),
                features: n.features.into_iter().collect(),
                dependencies,
            },
        );
    }
    if packages.is_empty() || !members.is_subset(&seen) || seen.len() != ids.len() {
        return Err("incomplete resolved graph".into());
    }
    let snapshot = Snapshot {
        schema: SCHEMA,
        revision,
        scope,
        lock_sha256: digest(lock),
        metadata_sha256: digest(metadata),
        packages,
    };
    let envelope = Envelope {
        sha256: hash_json(&snapshot)?,
        snapshot,
    };
    validate(&envelope)?;
    Ok(envelope)
}
pub fn validate(e: &Envelope) -> Result<()> {
    let s = &e.snapshot;
    if s.schema != SCHEMA
        || !valid_hash(&s.lock_sha256)
        || !valid_hash(&s.metadata_sha256)
        || e.sha256 != hash_json(s)?
    {
        return Err("snapshot schema or digest mismatch".into());
    }
    for (v, label) in [
        (&s.revision, "revision"),
        (&s.scope.project, "project"),
        (&s.scope.target, "target"),
        (&s.scope.toolchain, "toolchain"),
        (&s.scope.feature_selection, "feature selection"),
    ] {
        nonempty(v, label)?;
    }
    if s.packages.is_empty() || !s.packages.values().any(|p| p.workspace_member) {
        return Err("incomplete graph".into());
    }
    for (key, p) in &s.packages {
        if *key
            != serde_json::to_string(&(&p.name, &p.version, &p.source))
                .map_err(|e| e.to_string())?
        {
            return Err("package identity mismatch".into());
        }
        for (v, label) in [
            (&p.name, "name"),
            (&p.version, "version"),
            (&p.source, "source"),
        ] {
            nonempty(v, label)?;
        }
        for dep in &p.dependencies {
            if !s.packages.contains_key(&dep.package) || dep.kinds.is_empty() {
                return Err("dangling or incomplete dependency edge".into());
            }
        }
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Change {
    pub package: String,
    pub kind: String,
    pub fields: Vec<String>,
    pub executable_target: bool,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Report {
    pub schema: u32,
    pub baseline: String,
    pub candidate: String,
    pub scope_matches: bool,
    pub lock_changed: bool,
    pub changes: Vec<Change>,
    pub status: String,
    pub caveat: String,
}
pub fn compare(a: &Envelope, b: &Envelope) -> Result<Report> {
    validate(a)?;
    validate(b)?;
    let mut changes = Vec::new();
    let all: BTreeSet<_> = a
        .snapshot
        .packages
        .keys()
        .chain(b.snapshot.packages.keys())
        .collect();
    for k in all {
        let before = a.snapshot.packages.get(k);
        let after = b.snapshot.packages.get(k);
        let exec = before
            .into_iter()
            .chain(after)
            .any(|p| p.build_script || p.proc_macro);
        let (kind, fields) = match (before, after) {
            (None, Some(_)) => ("added", vec![]),
            (Some(_), None) => ("removed", vec![]),
            (Some(x), Some(y)) if x != y => {
                let mut f = Vec::new();
                if x.features != y.features {
                    f.push("features".into());
                }
                if x.dependencies != y.dependencies {
                    f.push("dependencies".into());
                }
                if x.build_script != y.build_script {
                    f.push("build_script".into());
                }
                if x.proc_macro != y.proc_macro {
                    f.push("proc_macro".into());
                }
                if x.rust_version != y.rust_version {
                    f.push("rust_version".into());
                }
                if x.workspace_member != y.workspace_member {
                    f.push("workspace_member".into());
                }
                ("changed", f)
            }
            _ => continue,
        };
        changes.push(Change {
            package: k.clone(),
            kind: kind.into(),
            fields,
            executable_target: exec,
        });
    }
    let same = a.snapshot.scope == b.snapshot.scope;
    let lock = a.snapshot.lock_sha256 != b.snapshot.lock_sha256;
    let status = if !same {
        "scope_mismatch"
    } else if lock || !changes.is_empty() {
        "review_required"
    } else {
        "inventory_unchanged"
    };
    Ok(Report {schema:SCHEMA,baseline:a.sha256.clone(),candidate:b.sha256.clone(),scope_matches:same,lock_changed:lock,changes,status:status.into(),caveat:"Inventory only. No dependency code was executed or audited. Metadata, lockfile, scope and revision correspondence must be established by the trusted collector.".into()})
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub schema: u32,
    pub baseline: String,
    pub candidate: String,
    pub reviewer: String,
    pub rationale: String,
}
pub fn gate(report: &Report, approval: Option<&Approval>) -> Result<&'static str> {
    if !report.scope_matches {
        return Err(
            "scope mismatch: compare identical project, target, toolchain and feature selection"
                .into(),
        );
    }
    if report.status == "inventory_unchanged" {
        return Ok("inventory_unchanged");
    }
    let a = approval.ok_or("review required; no matching approval supplied")?;
    if a.schema != SCHEMA
        || !valid_hash(&a.baseline)
        || !valid_hash(&a.candidate)
        || a.baseline != report.baseline
        || a.candidate != report.candidate
    {
        return Err("approval does not match exact snapshots".into());
    }
    nonempty(&a.reviewer, "reviewer")?;
    nonempty(&a.rationale, "rationale")?;
    Ok("review_record_matches")
}

pub mod admission;
pub mod strict_json;
