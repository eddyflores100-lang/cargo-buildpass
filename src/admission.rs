//! Offline trust and completeness checks. Signed claims are not execution proof.
use crate::{Envelope, Result, Scope, compare, digest, nonempty, valid_hash, validate};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Component, Path},
};
const V: u32 = 2;
const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_TOTAL: u64 = 512 * 1024 * 1024;
const MAX_FILES: usize = 20_000;

fn hash<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_vec(v)
        .map(|b| digest(&b))
        .map_err(|e| e.to_string())
}
fn hex_array<const N: usize>(s: &str) -> Result<[u8; N]> {
    hex::decode(s)
        .map_err(|_| "invalid hexadecimal".to_owned())?
        .try_into()
        .map_err(|_| "incorrect byte length".into())
}
fn ensure_hash(s: &str) -> Result<()> {
    if valid_hash(s) {
        Ok(())
    } else {
        Err("invalid sha256".into())
    }
}
fn valid_path(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 4096
        || !s.is_ascii()
        || s.chars().any(char::is_control)
        || s.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
    {
        return false;
    }
    s.split('/').all(|part| {
        if part.is_empty() || part.len() > 255 || part.ends_with(['.', ' ']) {
            return false;
        }
        let x = part.to_ascii_lowercase();
        if x == "." || x == ".." || x == ".git" || x == "target" {
            return false;
        }
        let stem = x.split('.').next().unwrap_or_default().trim_end();
        !matches!(stem, "con" | "prn" | "aux" | "nul" | "conin$" | "conout$")
            && !(stem.len() == 4
                && (stem.starts_with("com") || stem.starts_with("lpt"))
                && stem.as_bytes()[3].is_ascii_digit())
    }) && Path::new(s)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceRecord {
    pub schema: u32,
    pub files: BTreeMap<String, String>,
}
impl SourceRecord {
    pub fn fingerprint(&self) -> Result<String> {
        if self.schema != V || self.files.is_empty() || self.files.len() > MAX_FILES {
            return Err("invalid source manifest".into());
        }
        for (p, h) in &self.files {
            if !valid_path(p) {
                return Err("invalid tracked path".into());
            }
            ensure_hash(h)?;
        }
        // Reject collisions on case-insensitive filesystems.
        let folded: BTreeSet<_> = self.files.keys().map(|s| s.to_ascii_lowercase()).collect();
        if folded.len() != self.files.len() {
            return Err("case-colliding source paths".into());
        }
        // A manifest cannot name both a file and a descendant of that file.
        for path in &folded {
            for (idx, _) in path.match_indices('/') {
                if folded.contains(&path[..idx]) {
                    return Err("file/directory source conflict".into());
                }
            }
        }
        hash(self)
    }
}
/// Hash caller-supplied explicit tracked paths, not an implicit directory walk.
/// Intended for an immutable checkout; this is not a race-resistant filesystem sandbox.
pub fn record_source(root: &Path, paths: &[String]) -> Result<SourceRecord> {
    if paths.is_empty() || paths.len() > MAX_FILES {
        return Err("empty or excessive file list".into());
    }
    let root = fs::canonicalize(root).map_err(|e| e.to_string())?;
    let mut files = BTreeMap::new();
    let mut total = 0u64;
    for rel in paths {
        if !valid_path(rel) {
            return Err("invalid tracked path".into());
        }
        let mut p = root.clone();
        for part in rel.split('/') {
            p.push(part);
            let m = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
            if m.file_type().is_symlink() {
                return Err("source symlink refused".into());
            }
        }
        let m = fs::metadata(&p).map_err(|e| e.to_string())?;
        if !m.is_file() || m.len() > MAX_FILE {
            return Err("non-regular or oversized source file".into());
        }
        if !fs::canonicalize(&p)
            .map_err(|e| e.to_string())?
            .starts_with(&root)
        {
            return Err("source outside root".into());
        }
        let mut data = Vec::new();
        File::open(&p)
            .map_err(|e| e.to_string())?
            .take(MAX_FILE + 1)
            .read_to_end(&mut data)
            .map_err(|e| e.to_string())?;
        total = total.checked_add(data.len() as u64).ok_or("source limit")?;
        if data.len() as u64 > MAX_FILE
            || total > MAX_TOTAL
            || files.insert(rel.clone(), digest(&data)).is_some()
        {
            return Err("duplicate path or source limit exceeded".into());
        }
    }
    let r = SourceRecord { schema: V, files };
    r.fingerprint()?;
    Ok(r)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub public_key: String,
    pub role: String,
    pub valid_from: u64,
    pub valid_until: u64,
    pub revoked: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub target: String,
    pub toolchain: String,
    pub feature_selection: String,
}
impl Target {
    fn valid(&self) -> Result<()> {
        nonempty(&self.target, "target")?;
        nonempty(&self.toolchain, "toolchain")?;
        nonempty(&self.feature_selection, "features")
    }
    fn matches(&self, s: &Scope, project: &str) -> bool {
        s.project == project
            && s.target == self.target
            && s.toolchain == self.toolchain
            && s.feature_selection == self.feature_selection
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: u32,
    pub project: String,
    pub required_targets: BTreeSet<Target>,
    pub required_tools: BTreeMap<String, String>,
    pub keys: BTreeMap<String, TrustedKey>,
    pub max_age_seconds: u64,
}
impl Policy {
    pub fn fingerprint(&self) -> Result<String> {
        if self.schema != V
            || self.required_targets.is_empty()
            || self.required_targets.len() > 64
            || self.required_tools.is_empty()
            || self.required_tools.len() > 64
            || self.keys.is_empty()
            || self.keys.len() > 64
            || self.max_age_seconds == 0
            || self.max_age_seconds > 31 * 86400
        {
            return Err("invalid policy bounds".into());
        }
        nonempty(&self.project, "project")?;
        for t in &self.required_targets {
            t.valid()?;
        }
        for (t, v) in &self.required_tools {
            nonempty(t, "tool")?;
            nonempty(v, "tool version")?;
        }
        let mut known_public_keys = BTreeSet::new();
        for (id, k) in &self.keys {
            nonempty(id, "key id")?;
            let pk = hex_array::<32>(&k.public_key)?;
            let key = VerifyingKey::from_bytes(&pk).map_err(|_| "invalid public key")?;
            if key.is_weak() {
                return Err("weak public key refused".into());
            }
            if !known_public_keys.insert(pk)
                || !["reviewer", "attestor"].contains(&k.role.as_str())
                || k.valid_until <= k.valid_from
            {
                return Err("duplicate key or invalid key scope".into());
            }
        }
        hash(self)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixRow {
    pub base: Envelope,
    pub candidate: Envelope,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: u32,
    pub project: String,
    pub base_revision: String,
    pub candidate_revision: String,
    pub base_source: SourceRecord,
    pub candidate_source: SourceRecord,
    pub rows: Vec<MatrixRow>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub schema: u32,
    pub kind: String,
    pub policy_sha256: String,
    pub request_sha256: String,
    pub key_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub rationale: String,
    pub target: Option<Target>,
    pub tool: Option<String>,
    pub tool_version: Option<String>,
    pub artifact_sha256: Option<String>,
    pub outcome: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedClaim {
    pub claim: Claim,
    pub signature: String,
}
fn message(c: &Claim) -> Result<Vec<u8>> {
    let mut b = b"cargo-buildpass:claim:v2\0".to_vec();
    b.extend(serde_json::to_vec(c).map_err(|e| e.to_string())?);
    Ok(b)
}
pub fn sign(c: Claim, seed: &[u8; 32]) -> Result<SignedClaim> {
    let key = SigningKey::from_bytes(seed);
    let signature = hex::encode(key.sign(&message(&c)?).to_bytes());
    Ok(SignedClaim {
        claim: c,
        signature,
    })
}
pub fn verify_claim(s: &SignedClaim, p: &Policy, request_hash: &str, now: u64) -> Result<()> {
    let policy_hash = p.fingerprint()?;
    verify_claim_with_hash(s, p, &policy_hash, request_hash, now)
}
fn verify_claim_with_hash(
    s: &SignedClaim,
    p: &Policy,
    policy_hash: &str,
    request_hash: &str,
    now: u64,
) -> Result<()> {
    let c = &s.claim;
    if c.schema != V || c.policy_sha256 != policy_hash || c.request_sha256 != request_hash {
        return Err("wrong policy or request scope".into());
    }
    if c.issued_at > now
        || c.expires_at <= now
        || c.expires_at <= c.issued_at
        || now - c.issued_at > p.max_age_seconds
        || c.expires_at - c.issued_at > p.max_age_seconds
    {
        return Err("expired, future or overlong claim".into());
    }
    nonempty(&c.rationale, "rationale")?;
    if c.rationale.len() > 4096 {
        return Err("rationale too long".into());
    }
    let k = p.keys.get(&c.key_id).ok_or("unknown signing key")?;
    if k.revoked
        || c.issued_at < k.valid_from
        || c.expires_at > k.valid_until
        || now >= k.valid_until
    {
        return Err("revoked or out-of-scope key".into());
    }
    match c.kind.as_str() {
        "approval"
            if k.role == "reviewer"
                && c.target.is_none()
                && c.tool.is_none()
                && c.tool_version.is_none()
                && c.artifact_sha256.is_none()
                && c.outcome.is_none() => {}
        "tool" if k.role == "attestor" => {
            let t = c.target.as_ref().ok_or("missing target")?;
            if !p.required_targets.contains(t) {
                return Err("unexpected target".into());
            }
            let tool = c.tool.as_ref().ok_or("missing tool")?;
            if p.required_tools.get(tool) != c.tool_version.as_ref()
                || !p.required_tools.contains_key(tool)
            {
                return Err("unexpected tool/version".into());
            }
            ensure_hash(c.artifact_sha256.as_ref().ok_or("missing artifact hash")?)?;
            if !matches!(
                c.outcome.as_deref(),
                Some("passed" | "failed" | "not_run" | "unknown")
            ) {
                return Err("invalid outcome".into());
            }
        }
        _ => return Err("invalid claim kind or key role".into()),
    }
    let key = VerifyingKey::from_bytes(&hex_array::<32>(&k.public_key)?)
        .map_err(|_| "invalid public key")?;
    let sig = Signature::from_bytes(&hex_array::<64>(&s.signature)?);
    key.verify_strict(&message(c)?, &sig)
        .map_err(|_| "signature verification failed".into())
}
impl Request {
    pub fn fingerprint(&self) -> Result<String> {
        if self.schema != V || self.rows.is_empty() || self.rows.len() > 64 {
            return Err("invalid request".into());
        }
        nonempty(&self.project, "project")?;
        nonempty(&self.base_revision, "base revision")?;
        nonempty(&self.candidate_revision, "candidate revision")?;
        self.base_source.fingerprint()?;
        self.candidate_source.fingerprint()?;
        for source in [&self.base_source, &self.candidate_source] {
            if !source.files.contains_key("Cargo.toml") || !source.files.contains_key("Cargo.lock")
            {
                return Err("source manifest must include root Cargo.toml and Cargo.lock".into());
            }
        }
        let mut scopes = BTreeSet::new();
        for row in &self.rows {
            validate(&row.base)?;
            validate(&row.candidate)?;
            let a = &row.base.snapshot;
            let b = &row.candidate.snapshot;
            if a.revision != self.base_revision
                || b.revision != self.candidate_revision
                || a.scope != b.scope
                || a.scope.project != self.project
                || self.base_source.files.get("Cargo.lock") != Some(&a.lock_sha256)
                || self.candidate_source.files.get("Cargo.lock") != Some(&b.lock_sha256)
            {
                return Err("inconsistent revision or matrix scope".into());
            }
            let t = Target {
                target: a.scope.target.clone(),
                toolchain: a.scope.toolchain.clone(),
                feature_selection: a.scope.feature_selection.clone(),
            };
            if !scopes.insert(t) {
                return Err("duplicate matrix scope".into());
            }
        }
        hash(self)
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolArtifact {
    pub record: SignedClaim,
    pub artifact_path: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionInput {
    pub request: Request,
    pub approvals: Vec<SignedClaim>,
    pub evidence: Vec<ToolArtifact>,
}
#[derive(Debug, Serialize)]
pub struct Decision {
    pub status: String,
    pub request_sha256: String,
    pub source_changed: bool,
    pub graph_changes: usize,
    pub missing: Vec<String>,
    pub verified_tools: usize,
    pub verified_approval: bool,
    pub caveat: String,
}
/// Preflight signatures and scopes before the CLI opens any evidence files.
pub fn evidence_paths(input: &AdmissionInput, policy: &Policy, now: u64) -> Result<Vec<String>> {
    let request_hash = input.request.fingerprint()?;
    let policy_hash = policy.fingerprint()?;
    if input.request.project != policy.project
        || input.approvals.len() > 64
        || input.evidence.len() > policy.required_targets.len() * policy.required_tools.len()
    {
        return Err("project or evidence count mismatch".into());
    }
    let mut slots = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for e in &input.evidence {
        verify_claim_with_hash(&e.record, policy, &policy_hash, &request_hash, now)?;
        let c = &e.record.claim;
        if c.kind != "tool" || !valid_path(&e.artifact_path) {
            return Err("invalid evidence kind or path".into());
        }
        if !slots.insert((c.target.clone(), c.tool.clone())) {
            return Err("duplicate tool evidence".into());
        }
        paths.insert(e.artifact_path.clone());
    }
    Ok(paths.into_iter().collect())
}
pub fn decide(
    input: &AdmissionInput,
    policy: &Policy,
    now: u64,
    artifacts: &BTreeMap<String, String>,
) -> Result<Decision> {
    let request_hash = input.request.fingerprint()?;
    let policy_hash = policy.fingerprint()?;
    if input.request.project != policy.project {
        return Err("project mismatch".into());
    }
    let mut missing = Vec::new();
    let mut graph_changes = 0;
    for row in &input.request.rows {
        let scope = &row.candidate.snapshot.scope;
        if !policy
            .required_targets
            .iter()
            .any(|t| t.matches(scope, &policy.project))
        {
            return Err("unexpected matrix target".into());
        }
        let report = compare(&row.base, &row.candidate)?;
        graph_changes += report.changes.len() + usize::from(report.lock_changed);
    }
    for target in &policy.required_targets {
        if !input
            .request
            .rows
            .iter()
            .any(|row| target.matches(&row.candidate.snapshot.scope, &policy.project))
        {
            missing.push(format!(
                "matrix:{}",
                serde_json::to_string(target).map_err(|e| e.to_string())?
            ));
        }
    }
    let source_changed =
        input.request.base_source.fingerprint()? != input.request.candidate_source.fingerprint()?;
    if input.approvals.len() > 64 || input.evidence.len() > 4096 {
        return Err("too many claims".into());
    }
    let mut approved = false;
    let mut reviewers = BTreeSet::new();
    for a in &input.approvals {
        verify_claim_with_hash(a, policy, &policy_hash, &request_hash, now)?;
        if a.claim.kind != "approval" || !reviewers.insert(a.claim.key_id.clone()) {
            return Err("unexpected or duplicate review".into());
        }
        approved = true;
    }
    // Source and graph changes both require signed approval; a fresh verified tool
    // matrix is required even when inventory and source are unchanged.
    if (source_changed || graph_changes > 0) && !approved {
        missing.push("signed review".into());
    }
    let mut passed = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for e in &input.evidence {
        verify_claim_with_hash(&e.record, policy, &policy_hash, &request_hash, now)?;
        let c = &e.record.claim;
        if c.kind != "tool" {
            return Err("unexpected evidence kind".into());
        }
        let slot = (
            c.target.clone().ok_or("target missing")?,
            c.tool.clone().ok_or("tool missing")?,
        );
        if !seen.insert(slot.clone()) {
            return Err("duplicate tool claim; ambiguous matrix".into());
        }
        if artifacts.get(&e.artifact_path) != c.artifact_sha256.as_ref() {
            return Err("artifact bytes mismatch or not supplied".into());
        }
        if c.outcome.as_deref() == Some("passed") {
            passed.insert(slot);
        }
    }
    for target in &policy.required_targets {
        for tool in policy.required_tools.keys() {
            if !passed.contains(&(target.clone(), tool.clone())) {
                missing.push(format!(
                    "tool:{tool}:{}",
                    serde_json::to_string(target).map_err(|e| e.to_string())?
                ));
            }
        }
    }
    Ok(Decision{status:if missing.is_empty(){"policy_evidence_satisfied"}else{"blocked"}.into(),request_sha256:request_hash,source_changed,graph_changes,verified_tools:passed.len(),verified_approval:approved,missing,caveat:"Authorized signed claims and matching bytes; not proof of actual tool execution, safety, or complete source collection. Trust policy, clock, collector and attestors must be independently controlled.".into()})
}
