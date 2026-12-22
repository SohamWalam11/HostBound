//! Record and replay: `hostbound run --record trace.json` and
//! `hostbound replay trace.json module.wasm`.
//!
//! A recorded run uses deterministic mode (`Policy::deterministic_seed`):
//! clocks and randomness come from the seed, so every host call result is a
//! function of what the trace stores (policy, seed, entry point, stdin) and
//! of the preopened directories' contents. Replaying the trace therefore
//! repeats the run exactly, down to the fuel used. The trace also stores a
//! digest of each preopened directory, so a replay can tell when the files
//! differ.

use std::path::Path;

use base64::Engine as _;
use hostbound::receipt::sha256;
use hostbound::{Outcome, Policy, RunReport};
use serde::{Deserialize, Serialize};

/// Largest total size of preopened files hashed into a trace.
const MAX_DIGEST_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Trace {
    pub format: u32,
    pub hostbound: String,
    /// `hostbound::engine_fingerprint` of the policy. Missing in traces
    /// recorded before it was added.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub engine: String,
    pub module_sha256: String,
    pub entry: String,
    pub policy: Policy,
    pub stdin_base64: String,
    pub preopens: Vec<DirDigest>,
    pub result: TraceResult,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct DirDigest {
    pub guest_path: String,
    /// `None` when the directory was too large to hash.
    pub sha256: Option<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct TraceResult {
    pub outcome: String,
    pub exit_code: Option<i32>,
    pub detail: String,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub fuel_consumed: u64,
}

impl TraceResult {
    pub fn of(r: &RunReport<()>) -> Self {
        let (outcome, exit_code, detail) = match &r.outcome {
            Outcome::Exited(c) => ("exited", Some(*c), String::new()),
            Outcome::Violation(v) => ("stopped", None, v.to_string()),
            Outcome::Trap(t) => ("trapped", None, t.clone()),
        };
        Self {
            outcome: outcome.to_owned(),
            exit_code,
            detail,
            stdout_sha256: sha256(&r.stdout),
            stderr_sha256: sha256(&r.stderr),
            fuel_consumed: r.fuel_consumed,
        }
    }

    /// Lines describing how `other` differs from `self`.
    pub fn differences(&self, other: &Self) -> Vec<String> {
        let mut d = Vec::new();
        let mut cmp = |name: &str, a: String, b: String| {
            if a != b {
                d.push(format!("{name}: recorded {a}, replayed {b}"));
            }
        };
        cmp("outcome", self.outcome.clone(), other.outcome.clone());
        cmp(
            "exit code",
            format!("{:?}", self.exit_code),
            format!("{:?}", other.exit_code),
        );
        cmp("detail", self.detail.clone(), other.detail.clone());
        cmp(
            "stdout",
            self.stdout_sha256.clone(),
            other.stdout_sha256.clone(),
        );
        cmp(
            "stderr",
            self.stderr_sha256.clone(),
            other.stderr_sha256.clone(),
        );
        cmp(
            "fuel",
            self.fuel_consumed.to_string(),
            other.fuel_consumed.to_string(),
        );
        d
    }
}

/// A random seed from the standard library's per-process random keys.
pub fn random_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    h.finish()
}

/// Digests of the policy's preopened directories, in policy order.
pub fn preopen_digests(policy: &Policy) -> Vec<DirDigest> {
    policy
        .wasi
        .iter()
        .flat_map(|w| &w.preopens)
        .map(|p| DirDigest {
            guest_path: p.guest_path.clone(),
            sha256: dir_digest(&p.host_path),
        })
        .collect()
}

/// SHA-256 over every file's relative path, size and contents, in sorted
/// order. `None` if the tree holds more than `MAX_DIGEST_BYTES` or cannot
/// be read.
fn dir_digest(root: &Path) -> Option<String> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).ok()? {
            let entry = entry.ok()?;
            let ty = entry.file_type().ok()?;
            if ty.is_dir() {
                stack.push(entry.path());
            } else if ty.is_file() {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    let mut total = 0u64;
    let mut buf = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(root)
            .ok()?
            .to_string_lossy()
            .replace('\\', "/");
        let data = std::fs::read(&f).ok()?;
        total += data.len() as u64;
        if total > MAX_DIGEST_BYTES {
            return None;
        }
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
        buf.extend_from_slice(&sha256(&data).into_bytes());
    }
    Some(sha256(&buf))
}

pub fn record(
    path: &Path,
    module: &[u8],
    policy: &Policy,
    entry: &str,
    stdin: &[u8],
    report: &RunReport<()>,
) -> Result<(), String> {
    let trace = Trace::of(module, policy, entry, stdin, report)?;
    let text = serde_json::to_string_pretty(&trace).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

impl Trace {
    /// The trace of one run. Replayable when `policy` is deterministic.
    pub fn of(
        module: &[u8],
        policy: &Policy,
        entry: &str,
        stdin: &[u8],
        report: &RunReport<()>,
    ) -> Result<Self, String> {
        Ok(Trace {
            format: 1,
            hostbound: env!("CARGO_PKG_VERSION").to_owned(),
            engine: hostbound::engine_fingerprint(policy).map_err(|e| e.to_string())?,
            module_sha256: sha256(module),
            entry: entry.to_owned(),
            policy: policy.clone(),
            stdin_base64: base64::engine::general_purpose::STANDARD.encode(stdin),
            preopens: preopen_digests(policy),
            result: TraceResult::of(report),
        })
    }
}

pub fn load(path: &Path) -> Result<(Trace, Vec<u8>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let trace: Trace =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if trace.format != 1 {
        return Err(format!(
            "{}: trace format {} is not supported",
            path.display(),
            trace.format
        ));
    }
    let stdin = base64::engine::general_purpose::STANDARD
        .decode(&trace.stdin_base64)
        .map_err(|e| format!("{}: stdin: {e}", path.display()))?;
    Ok((trace, stdin))
}
