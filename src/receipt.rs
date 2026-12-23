//! Signed run receipts (feature `receipts`).
//!
//! A receipt records what ran and what it cost: digests of the module, the
//! policy, the input and the output, plus the outcome, fuel used and peak
//! memory. It is signed with Ed25519, so anyone holding the signer's public
//! key can check that a run happened as stated. A plugin marketplace can use
//! it to bill for fuel; a user can use it to show which exact module produced
//! an output.
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use hostbound::receipt::{Receipt, ReceiptSigner};
//! use hostbound::{Policy, Sandbox};
//!
//! let wasm = wat::parse_str(r#"(module (func (export "_start")))"#)?;
//! let policy = Policy::default();
//! let sandbox: Sandbox = Sandbox::new(policy.clone())?;
//! let report = sandbox.run(&sandbox.compile(&wasm)?, "_start", b"", ())?;
//!
//! let signer = ReceiptSigner::generate()?;
//! let receipt = signer.sign(&wasm, &policy, b"", &report)?;
//! let json = receipt.to_json()?;
//!
//! let back = Receipt::from_json(&json)?;
//! back.verify_with(&signer.public_key_hex())?; // signed by this key
//! assert!(back.is_for_module(&wasm));
//! # Ok(()) }
//! ```
//!
//! What a receipt does *not* prove: that the signer ran the module honestly.
//! It proves the signer vouches for these numbers. Trust it as much as you
//! trust whoever holds the key.

use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Outcome, Policy, RunReport};

/// Domain separation: a receipt signature cannot be mistaken for a signature
/// over anything else.
const CONTEXT: &[u8] = b"hostbound-receipt-v1\n";

/// What the receipt attests. All digests are lowercase hex SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ReceiptPayload {
    /// Receipt format version: 3 for receipts with `labels`, 2 without, or
    /// 1 for receipts without `engine`.
    pub format: u32,
    /// The `hostbound` version that ran the guest.
    pub hostbound: String,
    /// The engine fingerprint ([`crate::engine_fingerprint`]): Wasmtime
    /// version, compiler settings and target. Empty in format 1 receipts,
    /// and then left out of the signed bytes, so those still verify.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub engine: String,
    /// Digest of the module or component bytes.
    pub module_sha256: String,
    /// Digest of the policy, serialized as JSON.
    pub policy_sha256: String,
    /// Digest of stdin.
    pub stdin_sha256: String,
    /// `"exited"`, `"stopped"` or `"trapped"`.
    pub outcome: String,
    /// The guest's exit code, if it exited.
    pub exit_code: Option<i32>,
    /// The violation or trap, in words. Empty when the guest exited.
    pub detail: String,
    /// Digest of the captured stdout.
    pub stdout_sha256: String,
    /// Digest of the captured stderr.
    pub stderr_sha256: String,
    /// Fuel used.
    pub fuel_consumed: u64,
    /// Peak of the shared memory budget, in bytes.
    pub peak_memory_bytes: u64,
    /// Wall-clock time, in microseconds.
    pub elapsed_us: u64,
    /// When the receipt was signed, in seconds since the Unix epoch.
    pub issued_at: u64,
    /// Taint labels of the output ([`run_labels`]): sorted, no duplicates.
    /// Empty before format 3, and then left out of the signed bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
}

/// A signed [`ReceiptPayload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// What is attested.
    pub payload: ReceiptPayload,
    /// The signer's Ed25519 public key, hex.
    pub public_key: String,
    /// Ed25519 signature over the payload, hex.
    pub signature: String,
}

/// Why a receipt is not valid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReceiptError {
    /// The receipt or key is not well formed.
    #[error("malformed receipt: {0}")]
    Malformed(String),
    /// The signature does not match the payload and public key.
    #[error("signature does not match the receipt")]
    BadSignature,
    /// The receipt is validly signed, but by a different key.
    #[error("signed by {found}, not by the trusted key {expected}")]
    WrongKey {
        /// The trusted key.
        expected: String,
        /// The key that signed the receipt.
        found: String,
    },
}

/// An Ed25519 signing key for receipts.
pub struct ReceiptSigner {
    key: SigningKey,
}

impl std::fmt::Debug for ReceiptSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiptSigner")
            .field("public_key", &self.public_key_hex())
            .finish_non_exhaustive()
    }
}

impl ReceiptSigner {
    /// A new random key, from the operating system's random source.
    pub fn generate() -> Result<Self, ReceiptError> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|e| ReceiptError::Malformed(e.to_string()))?;
        Ok(Self::from_secret(&secret))
    }

    /// The key with this 32-byte secret.
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(secret),
        }
    }

    /// Parses a secret written by [`ReceiptSigner::secret_hex`].
    pub fn from_secret_hex(text: &str) -> Result<Self, ReceiptError> {
        let bytes: [u8; 32] = unhex(text.trim())?
            .try_into()
            .map_err(|_| ReceiptError::Malformed("a secret key is 32 bytes".into()))?;
        Ok(Self::from_secret(&bytes))
    }

    /// The secret, hex. Keep it private.
    pub fn secret_hex(&self) -> String {
        hex(&self.key.to_bytes())
    }

    /// The public key, hex. Share it with whoever verifies receipts.
    pub fn public_key_hex(&self) -> String {
        hex(&self.key.verifying_key().to_bytes())
    }

    /// Signs a receipt for one run.
    ///
    /// Pass the same module bytes, policy and stdin the run used: the
    /// receipt records their digests.
    pub fn sign<T>(
        &self,
        module: &[u8],
        policy: &Policy,
        stdin: &[u8],
        report: &RunReport<T>,
    ) -> Result<Receipt, ReceiptError> {
        self.sign_labeled(module, policy, stdin, report, &[])
    }

    /// Like [`ReceiptSigner::sign`], also signing the output's taint labels,
    /// as [`run_labels`] gives them.
    pub fn sign_labeled<T>(
        &self,
        module: &[u8],
        policy: &Policy,
        stdin: &[u8],
        report: &RunReport<T>,
        labels: &[String],
    ) -> Result<Receipt, ReceiptError> {
        let labels = normalize(labels.iter().cloned());
        let policy_json =
            serde_json::to_vec(policy).map_err(|e| ReceiptError::Malformed(e.to_string()))?;
        let (outcome, exit_code, detail) = match &report.outcome {
            Outcome::Exited(c) => ("exited", Some(*c), String::new()),
            Outcome::Violation(v) => ("stopped", None, v.to_string()),
            Outcome::Trap(t) => ("trapped", None, t.clone()),
        };
        let engine = crate::engine_fingerprint(policy)
            .map_err(|e| ReceiptError::Malformed(format!("engine: {e}")))?;
        let payload = ReceiptPayload {
            format: if labels.is_empty() { 2 } else { 3 },
            hostbound: env!("CARGO_PKG_VERSION").to_owned(),
            engine,
            module_sha256: sha256(module),
            policy_sha256: sha256(&policy_json),
            stdin_sha256: sha256(stdin),
            outcome: outcome.to_owned(),
            exit_code,
            detail,
            stdout_sha256: sha256(&report.stdout),
            stderr_sha256: sha256(&report.stderr),
            fuel_consumed: report.fuel_consumed,
            peak_memory_bytes: report.peak_budget_bytes,
            elapsed_us: u64::try_from(report.elapsed.as_micros()).unwrap_or(u64::MAX),
            issued_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            labels,
        };
        let signature = self.key.sign(&signed_bytes(&payload)?);
        Ok(Receipt {
            payload,
            public_key: self.public_key_hex(),
            signature: hex(&signature.to_bytes()),
        })
    }
}

impl Receipt {
    /// Checks the signature against the public key stored in the receipt.
    ///
    /// This only shows the receipt was not altered after signing. To know
    /// *who* signed it, use [`Receipt::verify_with`] and a key you trust.
    pub fn verify(&self) -> Result<(), ReceiptError> {
        let key: [u8; 32] = unhex(&self.public_key)?
            .try_into()
            .map_err(|_| ReceiptError::Malformed("a public key is 32 bytes".into()))?;
        let key = VerifyingKey::from_bytes(&key)
            .map_err(|_| ReceiptError::Malformed("not an Ed25519 public key".into()))?;
        let sig: [u8; 64] = unhex(&self.signature)?
            .try_into()
            .map_err(|_| ReceiptError::Malformed("a signature is 64 bytes".into()))?;
        key.verify_strict(&signed_bytes(&self.payload)?, &Signature::from_bytes(&sig))
            .map_err(|_| ReceiptError::BadSignature)
    }

    /// Checks the signature, and that it was made by `trusted_public_key`
    /// (hex).
    pub fn verify_with(&self, trusted_public_key: &str) -> Result<(), ReceiptError> {
        let expected = trusted_public_key.trim().to_ascii_lowercase();
        if self.public_key.to_ascii_lowercase() != expected {
            return Err(ReceiptError::WrongKey {
                expected,
                found: self.public_key.clone(),
            });
        }
        self.verify()
    }

    /// Whether the receipt is for exactly these module bytes.
    pub fn is_for_module(&self, module: &[u8]) -> bool {
        self.payload.module_sha256 == sha256(module)
    }

    /// The receipt as pretty JSON.
    pub fn to_json(&self) -> Result<String, ReceiptError> {
        serde_json::to_string_pretty(self).map_err(|e| ReceiptError::Malformed(e.to_string()))
    }

    /// Parses a receipt written by [`Receipt::to_json`]. Does not verify it.
    pub fn from_json(text: &str) -> Result<Self, ReceiptError> {
        serde_json::from_str(text).map_err(|e| ReceiptError::Malformed(e.to_string()))
    }
}

/// Domain separation for [`ReceiptSigner::sign_statement`]: a statement
/// signature is never valid as a receipt signature, or for another `kind`.
fn statement_bytes(kind: &str, message: &[u8]) -> Vec<u8> {
    let mut v = b"hostbound-statement-v1\n".to_vec();
    v.extend_from_slice(kind.as_bytes());
    v.push(b'\n');
    v.extend_from_slice(message);
    v
}

impl ReceiptSigner {
    /// Signs `message` as a statement of type `kind` (for example
    /// `"mcp-tools"`), and returns the signature, hex. The signature is
    /// bound to `kind`, so it cannot be replayed as another kind of
    /// statement or as a receipt.
    pub fn sign_statement(&self, kind: &str, message: &[u8]) -> String {
        hex(&self.key.sign(&statement_bytes(kind, message)).to_bytes())
    }
}

/// Checks a signature made by [`ReceiptSigner::sign_statement`].
pub fn verify_statement(
    public_key: &str,
    kind: &str,
    message: &[u8],
    signature: &str,
) -> Result<(), ReceiptError> {
    let key: [u8; 32] = unhex(public_key.trim())?
        .try_into()
        .map_err(|_| ReceiptError::Malformed("a public key is 32 bytes".into()))?;
    let key = VerifyingKey::from_bytes(&key)
        .map_err(|_| ReceiptError::Malformed("not an Ed25519 public key".into()))?;
    let sig: [u8; 64] = unhex(signature.trim())?
        .try_into()
        .map_err(|_| ReceiptError::Malformed("a signature is 64 bytes".into()))?;
    key.verify_strict(
        &statement_bytes(kind, message),
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| ReceiptError::BadSignature)
}

/// The exact bytes signed: a context string and the payload's compact JSON.
/// Field order is fixed by the struct and values round-trip exactly (there
/// are no floats), so a parsed receipt re-serializes to the same bytes.
fn signed_bytes(payload: &ReceiptPayload) -> Result<Vec<u8>, ReceiptError> {
    let mut v = CONTEXT.to_vec();
    serde_json::to_writer(&mut v, payload).map_err(|e| ReceiptError::Malformed(e.to_string()))?;
    Ok(v)
}

/// Most labels one run accepts from its caller.
pub const MAX_LABELS: usize = 64;
/// Longest label, in bytes.
pub const MAX_LABEL_BYTES: usize = 128;

/// Taint labels of a run's output: the caller's labels for what it passed
/// in (module, arguments, stdin), plus one per source the policy lets the
/// guest read on its own: `dir:<guest path>` for each preopened directory
/// and `net:<grant>` for each network grant. The guest may copy any input
/// into its output, so the output carries all of them. Sorted, no
/// duplicates.
///
/// A caller that tracks taint (CaMeL, FIDES and similar planners) passes
/// the labels of the data it hands the guest and gets back the labels of
/// what the guest produced, signed into the receipt.
pub fn run_labels(policy: &Policy, caller: &[String]) -> Result<Vec<String>, ReceiptError> {
    if caller.len() > MAX_LABELS {
        return Err(ReceiptError::Malformed(format!(
            "{} labels, at most {MAX_LABELS}",
            caller.len()
        )));
    }
    for l in caller {
        if l.is_empty() || l.len() > MAX_LABEL_BYTES || l.chars().any(char::is_control) {
            return Err(ReceiptError::Malformed(format!(
                "label {l:?}: give 1 to {MAX_LABEL_BYTES} bytes, no control characters"
            )));
        }
    }
    let mut all = caller.to_vec();
    if let Some(w) = &policy.wasi {
        all.extend(w.preopens.iter().map(|p| format!("dir:{}", p.guest_path)));
        all.extend(w.network.iter().map(|n| format!("net:{n}")));
    }
    Ok(normalize(all.into_iter()))
}

fn normalize(labels: impl Iterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = labels.collect();
    v.sort();
    v.dedup();
    v
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn unhex(text: &str) -> Result<Vec<u8>, ReceiptError> {
    let bad = || ReceiptError::Malformed(format!("`{text}` is not hex"));
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(bad());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| bad()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Sandbox;

    fn receipt() -> (ReceiptSigner, Vec<u8>, Receipt) {
        let wasm = wat::parse_str(r#"(module (func (export "_start")))"#).unwrap();
        let policy = Policy::default();
        let sandbox: Sandbox = Sandbox::new(policy.clone()).unwrap();
        let report = sandbox
            .run(&sandbox.compile(&wasm).unwrap(), "_start", b"in", ())
            .unwrap();
        let signer = ReceiptSigner::from_secret(&[7; 32]);
        let r = signer.sign(&wasm, &policy, b"in", &report).unwrap();
        (signer, wasm, r)
    }

    #[test]
    fn round_trips_and_verifies() {
        let (signer, wasm, r) = receipt();
        assert_eq!(r.payload.outcome, "exited");
        assert_eq!(r.payload.exit_code, Some(0));
        assert_eq!(r.payload.stdin_sha256, sha256(b"in"));
        let back = Receipt::from_json(&r.to_json().unwrap()).unwrap();
        assert_eq!(back, r);
        back.verify().unwrap();
        back.verify_with(&signer.public_key_hex()).unwrap();
        assert!(back.is_for_module(&wasm));
        assert!(!back.is_for_module(b"other"));
    }

    #[test]
    fn tampering_is_detected() {
        let (_, _, mut r) = receipt();
        r.payload.fuel_consumed += 1;
        assert_eq!(r.verify(), Err(ReceiptError::BadSignature));
    }

    #[test]
    fn another_key_is_rejected() {
        let (_, _, r) = receipt();
        let other = ReceiptSigner::from_secret(&[8; 32]);
        assert!(matches!(
            r.verify_with(&other.public_key_hex()),
            Err(ReceiptError::WrongKey { .. })
        ));
        // Swapping in another public key breaks the signature.
        let mut forged = r.clone();
        forged.public_key = other.public_key_hex();
        assert_eq!(forged.verify(), Err(ReceiptError::BadSignature));
    }

    #[test]
    fn secret_hex_round_trips() {
        let s = ReceiptSigner::generate().unwrap();
        let back = ReceiptSigner::from_secret_hex(&s.secret_hex()).unwrap();
        assert_eq!(back.public_key_hex(), s.public_key_hex());
        assert!(ReceiptSigner::from_secret_hex("zz").is_err());
    }

    #[test]
    fn records_the_engine() {
        let (_, _, r) = receipt();
        assert_eq!(r.payload.format, 2);
        assert_eq!(
            r.payload.engine,
            crate::engine_fingerprint(&Policy::default()).unwrap()
        );
        assert_eq!(r.payload.engine.len(), 16);
        // Changing the engine field breaks the signature.
        let mut forged = r.clone();
        forged.payload.engine = "0".repeat(16);
        assert_eq!(forged.verify(), Err(ReceiptError::BadSignature));
    }

    #[test]
    fn format_1_receipts_still_verify() {
        // A format 1 receipt has no `engine`; it was signed without one.
        let (signer, _, r) = receipt();
        let mut payload = r.payload.clone();
        payload.format = 1;
        payload.engine.clear();
        let signature = signer.key.sign(&signed_bytes(&payload).unwrap());
        let old = Receipt {
            payload,
            public_key: signer.public_key_hex(),
            signature: hex(&signature.to_bytes()),
        };
        let json = old.to_json().unwrap();
        assert!(!json.contains("\"engine\""));
        Receipt::from_json(&json).unwrap().verify().unwrap();
    }

    #[test]
    fn statements_are_bound_to_their_kind() {
        let s = ReceiptSigner::from_secret(&[9; 32]);
        let sig = s.sign_statement("mcp-tools", b"[1,2]");
        let pk = s.public_key_hex();
        verify_statement(&pk, "mcp-tools", b"[1,2]", &sig).unwrap();
        assert_eq!(
            verify_statement(&pk, "mcp-tools", b"[1,3]", &sig),
            Err(ReceiptError::BadSignature)
        );
        assert_eq!(
            verify_statement(&pk, "other", b"[1,2]", &sig),
            Err(ReceiptError::BadSignature)
        );
    }

    #[test]
    fn sha256_known_value() {
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn labels_are_signed_and_unlabeled_receipts_keep_format_2() {
        let (_, _, plain) = receipt();
        assert_eq!(plain.payload.format, 2);
        assert!(!plain.to_json().unwrap().contains("\"labels\""));

        let wasm = wat::parse_str(r#"(module (func (export "_start")))"#).unwrap();
        let mut policy = Policy::default();
        policy.enable_wasi().network = vec!["tcp:example.com:443".into()];
        let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
        let report = sandbox
            .run(&sandbox.compile(&wasm).unwrap(), "_start", b"", ())
            .unwrap();
        let labels = run_labels(&policy, &["web:untrusted".into(), "user".into()]).unwrap();
        assert_eq!(labels, ["net:tcp:example.com:443", "user", "web:untrusted"]);
        let signer = ReceiptSigner::from_secret(&[7; 32]);
        let r = signer
            .sign_labeled(&wasm, &policy, b"", &report, &labels)
            .unwrap();
        assert_eq!(r.payload.format, 3);
        let mut back = Receipt::from_json(&r.to_json().unwrap()).unwrap();
        back.verify().unwrap();
        assert_eq!(back.payload.labels, labels);
        // Dropping a label breaks the signature.
        back.payload.labels.pop();
        assert_eq!(back.verify(), Err(ReceiptError::BadSignature));
    }

    #[test]
    fn bad_labels_are_refused() {
        let p = Policy::default();
        assert!(run_labels(&p, &[String::new()]).is_err());
        assert!(run_labels(&p, &["a\nb".into()]).is_err());
        assert!(run_labels(&p, &["x".repeat(MAX_LABEL_BYTES + 1)]).is_err());
        assert!(run_labels(&p, &vec!["a".to_owned(); MAX_LABELS + 1]).is_err());
        assert_eq!(
            run_labels(&p, &["b".into(), "a".into(), "b".into()]).unwrap(),
            ["a", "b"]
        );
    }
}
