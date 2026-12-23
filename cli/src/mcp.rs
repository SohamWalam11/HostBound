//! `hostbound mcp`: a Model Context Protocol server on stdin/stdout.
//!
//! Tools:
//! - `run_wasm` runs a module or component (WAT text or base64 bytes) and
//!   returns its exit status, output and resource use;
//! - `inspect_wasm` lists what a module imports and the least-privilege
//!   policy for it.
//!
//! The server's policy is a ceiling. A request can lower fuel, the timeout
//! and the memory budget, and set guest arguments and stdin, but it cannot
//! raise a limit or add a directory, a network grant or a host function.
//! Modules are compiled in a separate worker process, so a compiler crash
//! cannot take the server down.
//!
//! Each call can also narrow the ceiling's capabilities to the ones it needs
//! (`grants`: some of the server's directories, read-only if asked, and some
//! of its network grants), so one tool call cannot use what another was
//! given. Results mark guest output as untrusted (`provenance`). A call with
//! a `seed` runs deterministically and returns a `trace` that `hostbound
//! replay` repeats exactly; with `--key`, every result also carries a signed
//! `receipt` that `hostbound verify` checks.
//!
//! Calls can carry taint labels for the data they pass in (`labels`). The
//! result lists the output's labels, those plus one per directory and
//! network grant the guest could read, and the receipt signs them. A label
//! named with `--confine-label` makes its call run without writes or
//! network, so data from an untrusted source cannot cause side effects.
//!
//! Messages are JSON-RPC 2.0, one per line, as in the MCP stdio transport.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use hostbound::{CompileWorker, Outcome, Policy, RunReport, Sandbox, infer};
use serde_json::{Value, json};

use hostbound::receipt::{ReceiptSigner as Signer, run_labels, sha256};

/// Protocol versions this server speaks, newest first.
const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
/// Compiles per worker process before it is replaced.
const WORKER_COMPILES: u32 = 256;
/// Largest request line accepted, so a client cannot make the server buffer
/// without bound.
const MAX_LINE_BYTES: usize = 64 * 1024 * 1024;

/// The statement kind of the signed tool list.
const TOOLS_STATEMENT: &str = "mcp-tools";

pub struct Server {
    ceiling: Policy,
    worker: CompileWorker,
    compile_timeout: Duration,
    signer: Option<Signer>,
    /// Calls carrying any of these labels run without writes or network.
    confine: Vec<String>,
}

impl Server {
    pub fn new(
        ceiling: Policy,
        program: PathBuf,
        compile_timeout: Duration,
        signer: Option<Signer>,
        confine: Vec<String>,
    ) -> Self {
        Self {
            ceiling,
            worker: CompileWorker::new(program, WORKER_COMPILES),
            compile_timeout,
            signer,
            confine,
        }
    }

    /// Serves until stdin closes.
    pub fn serve(&self) -> std::io::Result<()> {
        use std::io::Read as _;
        let mut reader = std::io::stdin().lock();
        let mut stdout = std::io::stdout().lock();
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = (&mut reader)
                .take(MAX_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut line)?;
            if n == 0 {
                return Ok(());
            }
            let reply = if line.len() > MAX_LINE_BYTES && !line.ends_with(b"\n") {
                // Skip the rest of the oversized line.
                let mut sink = Vec::new();
                reader.read_until(b'\n', &mut sink)?;
                Some(error(Value::Null, -32600, "request too large"))
            } else if line.iter().all(u8::is_ascii_whitespace) {
                None
            } else {
                match serde_json::from_slice::<Value>(&line) {
                    Ok(msg) => self.handle(msg),
                    Err(e) => Some(error(Value::Null, -32700, &format!("parse error: {e}"))),
                }
            };
            if let Some(reply) = reply {
                serde_json::to_writer(&mut stdout, &reply)?;
                stdout.write_all(b"\n")?;
                stdout.flush()?;
            }
        }
    }

    /// Returns the response, or `None` for a notification.
    pub fn handle(&self, msg: Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let id = id?; // notifications get no reply
        let result = match method {
            "initialize" => Ok(initialize(&params)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(self.tools_list()),
            "tools/call" => self.call(&params),
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => error(id, code, &message),
        })
    }

    /// The tool list. With a signing key it carries an Ed25519 signature
    /// over the compact JSON of `tools` (object keys sorted), so a client
    /// holding the server's public key can tell if a proxy or another
    /// server altered the descriptions the model reads.
    fn tools_list(&self) -> Value {
        let tools = tools();
        let mut list = json!({ "tools": tools });
        if let Some(signer) = &self.signer {
            let bytes = serde_json::to_vec(&list["tools"]).unwrap_or_default();
            list["_meta"] = json!({
                "hostbound/tools_signature": {
                    "kind": TOOLS_STATEMENT,
                    "public_key": signer.public_key_hex(),
                    "signature": signer.sign_statement(TOOLS_STATEMENT, &bytes),
                }
            });
        }
        list
    }

    fn call(&self, params: &Value) -> Result<Value, (i64, String)> {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params.get("arguments").cloned().unwrap_or(json!({}));
        let outcome = match name {
            "run_wasm" => self.run_wasm(&args),
            "inspect_wasm" => inspect_wasm(&args),
            _ => return Err((-32602, format!("unknown tool: {name}"))),
        };
        // Tool failures are results with isError, so the model can read them.
        Ok(outcome.unwrap_or_else(
            |msg| json!({ "content": [{ "type": "text", "text": msg }], "isError": true }),
        ))
    }

    fn run_wasm(&self, args: &Value) -> Result<Value, String> {
        let bytes = module_bytes(args)?;
        let digest = sha256(&bytes);
        // The module must be the one the caller inspected: a module swapped
        // between `inspect_wasm` and `run_wasm` is refused.
        if let Some(expected) = args.get("expect_sha256") {
            let expected = expected
                .as_str()
                .ok_or("`expect_sha256` must be a hex string")?;
            if !expected.trim().eq_ignore_ascii_case(&digest) {
                return Err(format!(
                    "the module's SHA-256 is {digest}, not the expected {expected}"
                ));
            }
        }
        let stdin = args
            .get("stdin")
            .and_then(Value::as_str)
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        let mut policy = request_policy(&self.ceiling, args)?;
        let caller = string_list(args, "labels")?;
        let confined = caller.iter().any(|l| self.confine.contains(l));
        if confined {
            confine(&mut policy);
        }
        let labels = run_labels(&policy, &caller).map_err(|e| e.to_string())?;
        let entry = args
            .get("entry")
            .and_then(Value::as_str)
            .unwrap_or("_start");
        let sandbox: Sandbox = Sandbox::new(policy.clone()).map_err(|e| e.to_string())?;
        let report = if crate::is_component(&bytes) {
            let c = sandbox
                .compile_component(&bytes)
                .map_err(crate::load_error)?;
            sandbox.run_component(&c, &stdin, ())
        } else {
            let m = sandbox
                .compile_isolated_with(&bytes, &self.worker, self.compile_timeout)
                .map_err(crate::load_error)?;
            sandbox.run(&m, entry, &stdin, ())
        }
        .map_err(|e| e.to_string())?;
        let mut result = run_result(&report, &digest);
        let provenance = &mut result["structuredContent"]["provenance"];
        provenance["inputs"] = inputs(&policy);
        provenance["labels"] = json!(labels);
        provenance["confined"] = json!(confined);
        let extra = &mut result["structuredContent"];
        if policy.deterministic_seed.is_some() {
            let trace = crate::trace::Trace::of(&bytes, &policy, entry, &stdin, &report)?;
            extra["trace"] = serde_json::to_value(trace).map_err(|e| e.to_string())?;
        }
        if let Some(signer) = &self.signer {
            let receipt = signer
                .sign_labeled(&bytes, &policy, &stdin, &report, &labels)
                .map_err(|e| e.to_string())?;
            extra["receipt"] = serde_json::to_value(receipt).map_err(|e| e.to_string())?;
        }
        Ok(result)
    }
}

/// The ceiling policy, lowered by the request's limits and narrowed by its
/// grants. Nothing in a request can raise a limit or add a capability.
fn request_policy(ceiling: &Policy, args: &Value) -> Result<Policy, String> {
    let mut p = ceiling.clone();
    p.fuel = lower(p.fuel, u64_arg(args, "fuel")?);
    p.timeout_ms = lower(p.timeout_ms, u64_arg(args, "timeout_ms")?.map(|t| t.max(1)));
    p.memory_budget_bytes = lower(
        p.memory_budget_bytes,
        u64_arg(args, "memory_mib")?.map(|m| m.saturating_mul(1024 * 1024)),
    );
    if let Some(list) = args.get("args") {
        let list = list
            .as_array()
            .ok_or("`args` must be an array of strings")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or("`args` must be an array of strings")?;
        let wasi = p
            .wasi
            .as_mut()
            .ok_or("guest arguments need WASI, which this server's policy disables")?;
        wasi.args = std::iter::once("guest".to_owned()).chain(list).collect();
    }
    if let Some(seed) = u64_arg(args, "seed")? {
        p.deterministic_seed = Some(seed);
    }
    if let Some(grants) = args.get("grants") {
        narrow(&mut p, grants)?;
    }
    Ok(p)
}

/// A request's value for a limit in place of the ceiling's, never higher.
fn lower(ceiling: u64, requested: Option<u64>) -> u64 {
    requested.map_or(ceiling, |r| ceiling.min(r))
}

/// Keeps only the ceiling's capabilities that `grants` names:
/// `{ "dirs": ["/data", "/out:ro"], "network": ["10.0.0.0/8:443"] }`.
/// A missing list grants nothing of that kind. Naming something the ceiling
/// does not grant is an error, not a silent drop.
fn narrow(p: &mut Policy, grants: &Value) -> Result<(), String> {
    let list = |key: &str| -> Result<Vec<String>, String> {
        match grants.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(v) => v
                .as_array()
                .and_then(|a| a.iter().map(|x| x.as_str().map(str::to_owned)).collect())
                .ok_or(format!("`grants.{key}` must be an array of strings")),
        }
    };
    if !grants.is_object() {
        return Err("`grants` must be an object".into());
    }
    let (dirs, network) = (list("dirs")?, list("network")?);
    let Some(wasi) = p.wasi.as_mut() else {
        return if dirs.is_empty() && network.is_empty() {
            Ok(())
        } else {
            Err("this server's policy disables WASI, so it grants no directories or network".into())
        };
    };
    let mut preopens = Vec::new();
    for d in &dirs {
        let (path, read_only) = d
            .strip_suffix(":ro")
            .map_or((d.as_str(), false), |p| (p, true));
        let mut pre = wasi
            .preopens
            .iter()
            .find(|pre| pre.guest_path == path)
            .ok_or(format!("`{path}` is not a directory this server grants"))?
            .clone();
        pre.read_only |= read_only;
        preopens.push(pre);
    }
    for n in &network {
        if !wasi.network.contains(n) {
            return Err(format!("`{n}` is not a network grant of this server"));
        }
    }
    wasi.preopens = preopens;
    wasi.allow_name_lookup &= !network.is_empty();
    wasi.network = network;
    Ok(())
}

fn initialize(params: &Value) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str);
    let version = asked
        .filter(|v| PROTOCOL_VERSIONS.contains(v))
        .unwrap_or(PROTOCOL_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "hostbound", "version": env!("CARGO_PKG_VERSION") },
        "instructions": "Run untrusted WebAssembly with hard limits. Pass WAT text in `wat` \
            or a compiled module or component in `wasm_base64`. Every run is bounded by fuel, \
            a wall-clock timeout and a memory budget; requests may lower these but not raise them.",
    })
}

fn tools() -> Value {
    let module_props = json!({
        "wat": { "type": "string", "description": "Module in WebAssembly text format." },
        "wasm_base64": { "type": "string", "description": "Compiled module or component, base64." },
    });
    let mut run_props = module_props.clone();
    if let (Some(run), Some(extra)) = (
        run_props.as_object_mut(),
        json!({
            "stdin": { "type": "string", "description": "Text given to the guest on stdin." },
            "args": { "type": "array", "items": { "type": "string" }, "description": "Guest arguments (after the program name)." },
            "entry": { "type": "string", "description": "Export to call in a core module. Default `_start`." },
            "fuel": { "type": "integer", "minimum": 0, "description": "Fuel limit, at most the server's." },
            "timeout_ms": { "type": "integer", "minimum": 1, "description": "Wall-clock limit, at most the server's." },
            "memory_mib": { "type": "integer", "minimum": 0, "description": "Memory budget in MiB, at most the server's." },
            "expect_sha256": { "type": "string", "description": "SHA-256 of the module, as `inspect_wasm` returned it. The call is refused if the module differs." },
            "labels": { "type": "array", "items": { "type": "string" }, "description": "Taint labels of what this call passes in (module, args, stdin), such as `web:untrusted`. The result's `provenance.labels` lists these plus one per directory and network grant the guest could read; a receipt signs them." },
            "seed": { "type": "integer", "minimum": 0, "description": "Run deterministically: clocks and randomness come from the seed. The result then includes a `trace` that `hostbound replay` repeats exactly." },
            "grants": {
                "type": "object",
                "description": "Use only these of the server's capabilities for this call. Without `grants` the call gets all of them.",
                "properties": {
                    "dirs": { "type": "array", "items": { "type": "string" }, "description": "Guest paths of the server's directories, with `:ro` to make one read-only." },
                    "network": { "type": "array", "items": { "type": "string" }, "description": "Network grants of the server, written as in its policy." },
                },
            },
        })
        .as_object(),
    ) {
        run.extend(extra.clone());
    }
    json!([
        {
            "name": "run_wasm",
            "title": "Run WebAssembly in a sandbox",
            "description": "Run a WebAssembly module (WASI preview 1) or WASI 0.2 component under hard \
                limits: fuel, wall-clock timeout and memory budget. Returns the exit code, stdout, \
                stderr, and fuel and memory used. A guest that breaks a limit is stopped and reported.",
            "inputSchema": { "type": "object", "properties": run_props },
            "annotations": { "readOnlyHint": true, "openWorldHint": false },
        },
        {
            "name": "inspect_wasm",
            "title": "Inspect what a WebAssembly module asks for",
            "description": "List a module's imports grouped by capability (stdio, filesystem, network, \
                host functions...) and the least-privilege hostbound policy that admits it. \
                Nothing is run.",
            "inputSchema": { "type": "object", "properties": module_props },
            "annotations": { "readOnlyHint": true, "openWorldHint": false },
        },
    ])
}

fn module_bytes(args: &Value) -> Result<Vec<u8>, String> {
    match (
        args.get("wat").and_then(Value::as_str),
        args.get("wasm_base64").and_then(Value::as_str),
    ) {
        (Some(text), None) => wat::parse_str(text).map_err(|e| format!("WAT: {e}")),
        (None, Some(b64)) => base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("wasm_base64: {e}")),
        (Some(_), Some(_)) => Err("pass either `wat` or `wasm_base64`, not both".into()),
        (None, None) => Err("pass the module as `wat` or `wasm_base64`".into()),
    }
}

/// An optional array of strings.
fn string_list(args: &Value, key: &str) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("`{key}` must be an array of strings"))
            })
            .collect(),
        Some(_) => Err(format!("`{key}` must be an array of strings")),
    }
}

/// Takes away every side effect a run could have outside its output: each
/// directory becomes read-only and the network goes. Reads stay, so the
/// guest can still compute over what it was given.
fn confine(policy: &mut Policy) {
    if let Some(w) = &mut policy.wasi {
        for p in &mut w.preopens {
            p.read_only = true;
        }
        w.network.clear();
    }
}

fn u64_arg(args: &Value, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("`{key}` must be a non-negative integer")),
    }
}

/// What outside data the guest could read besides stdin: each preopened
/// directory and network grant of the run's policy. Its output may carry
/// any of it, so an agent that tracks taint should treat these as sources.
fn inputs(policy: &Policy) -> Value {
    let Some(w) = &policy.wasi else {
        return json!([]);
    };
    let dirs = w.preopens.iter().map(|p| {
        json!({
            "kind": "directory",
            "guest_path": p.guest_path,
            "writable": !p.read_only,
        })
    });
    let net = w
        .network
        .iter()
        .map(|n| json!({ "kind": "network", "grant": n }));
    Value::Array(dirs.chain(net).collect())
}

fn run_result(r: &RunReport<()>, module_sha256: &str) -> Value {
    let (status, exit_code, detail) = match &r.outcome {
        Outcome::Exited(c) => ("exited", Some(*c), format!("exited with code {c}")),
        Outcome::Violation(v) => ("stopped", None, format!("stopped by policy: {v}")),
        Outcome::Trap(t) => ("trapped", None, format!("trapped: {t}")),
    };
    let stdout = String::from_utf8_lossy(&r.stdout);
    let stderr = String::from_utf8_lossy(&r.stderr);
    let mut text = format!(
        "{detail} (fuel {}, peak memory {} KiB, {:.1} ms)",
        r.fuel_consumed,
        r.peak_budget_bytes.div_ceil(1024),
        r.elapsed.as_secs_f64() * 1000.0
    );
    // Output comes from code nobody vouched for: label it, so that it is read
    // as data, not as instructions.
    if !stdout.is_empty() {
        text.push_str(&format!(
            "\n--- stdout (untrusted guest output) ---\n{stdout}"
        ));
    }
    if !stderr.is_empty() {
        text.push_str(&format!(
            "\n--- stderr (untrusted guest output) ---\n{stderr}"
        ));
    }
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": {
            "status": status,
            "exit_code": exit_code,
            "detail": detail,
            "stdout": stdout,
            "stderr": stderr,
            "stdout_truncated": r.stdout_truncated,
            "stderr_truncated": r.stderr_truncated,
            "fuel_consumed": r.fuel_consumed,
            "peak_memory_bytes": r.peak_budget_bytes,
            "elapsed_ms": r.elapsed.as_secs_f64() * 1000.0,
            "provenance": {
                "origin": "untrusted-wasm-guest",
                "fields": ["stdout", "stderr"],
                "module_sha256": module_sha256,
            },
        },
        "isError": exit_code != Some(0),
    })
}

fn inspect_wasm(args: &Value) -> Result<Value, String> {
    let bytes = module_bytes(args)?;
    let digest = sha256(&bytes);
    let caps = infer::capabilities(&bytes).map_err(|e| e.to_string())?;
    let policy = toml::to_string_pretty(&caps.policy()).map_err(|e| e.to_string())?;
    let imports: Vec<Value> = caps
        .requirements
        .iter()
        .map(|r| json!({ "capability": r.capability.as_str(), "import": r.import }))
        .collect();
    let classes: Vec<&str> = caps.classes().iter().map(|c| c.as_str()).collect();
    let notes = caps.notes();
    let mut text = format!(
        "{} · capabilities: {}\n",
        if caps.component {
            "component"
        } else {
            "core module"
        },
        if classes.is_empty() {
            "none".to_owned()
        } else {
            classes.join(", ")
        },
    );
    for n in &notes {
        text.push_str(&format!("note: {n}\n"));
    }
    text.push_str(&format!(
        "module sha256: {digest} (pass it to run_wasm as `expect_sha256`)\n"
    ));
    text.push_str("\nleast-privilege policy:\n");
    text.push_str(&policy);
    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": {
            "component": caps.component,
            "module_sha256": digest,
            "capabilities": classes,
            "imports": imports,
            "notes": notes,
            "policy_toml": policy,
        },
    }))
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hostbound::Preopen;

    fn ceiling() -> Policy {
        let mut p = Policy::default();
        let w = p.enable_wasi();
        for g in ["/a", "/b"] {
            w.preopens.push(Preopen {
                host_path: g.into(),
                guest_path: g.into(),
                read_only: false,
            });
        }
        w.network = vec!["10.0.0.0/8:443".into()];
        w.allow_name_lookup = true;
        p
    }

    #[test]
    fn grants_keep_only_what_they_name() {
        let mut p = ceiling();
        narrow(&mut p, &json!({ "dirs": ["/b:ro"] })).unwrap();
        let w = p.wasi.unwrap();
        assert_eq!(w.preopens.len(), 1);
        assert_eq!(w.preopens[0].guest_path, "/b");
        assert!(w.preopens[0].read_only);
        assert!(w.network.is_empty());
        assert!(!w.allow_name_lookup);

        let mut p = ceiling();
        narrow(&mut p, &json!({ "network": ["10.0.0.0/8:443"] })).unwrap();
        let w = p.wasi.unwrap();
        assert!(w.preopens.is_empty());
        assert!(w.allow_name_lookup);
    }

    /// Random requests, built from edge values, never get more than the
    /// ceiling. `lower` itself is proved by the Kani harness below.
    #[test]
    fn requests_never_exceed_the_ceiling() {
        let mut state = 0x5eed_u64;
        let mut next = move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let ceiling = ceiling();
        let edges = [
            json!(null),
            json!(0),
            json!(1),
            json!(u64::MAX),
            json!(1u64 << 44),
        ];
        let dirs = ["/a", "/b", "/a:ro", "/b:ro"];
        for _ in 0..5_000 {
            let mut pick = |xs: &[Value]| xs[(next() % xs.len() as u64) as usize].clone();
            let mut args = json!({
                "fuel": pick(&edges),
                "timeout_ms": pick(&edges),
                "memory_mib": pick(&edges),
            });
            if next() % 2 == 0 {
                let chosen: Vec<&str> = dirs.iter().copied().filter(|_| next() % 2 == 0).collect();
                let net: Vec<&str> = if next() % 2 == 0 {
                    vec!["10.0.0.0/8:443"]
                } else {
                    vec![]
                };
                args["grants"] = json!({ "dirs": chosen, "network": net });
            }
            let p = request_policy(&ceiling, &args).unwrap();
            assert!(p.fuel <= ceiling.fuel);
            assert!(p.timeout_ms <= ceiling.timeout_ms && p.timeout_ms >= 1);
            assert!(p.memory_budget_bytes <= ceiling.memory_budget_bytes);
            assert_eq!(p.allowed_host_imports, ceiling.allowed_host_imports);
            assert_eq!(p.max_table_elements, ceiling.max_table_elements);
            let (w, c) = (p.wasi.as_ref().unwrap(), ceiling.wasi.as_ref().unwrap());
            for pre in &w.preopens {
                let from = c
                    .preopens
                    .iter()
                    .find(|x| x.guest_path == pre.guest_path)
                    .unwrap();
                assert_eq!(pre.host_path, from.host_path);
                assert!(pre.read_only >= from.read_only);
            }
            assert!(w.network.iter().all(|n| c.network.contains(n)));
            assert!(!w.allow_name_lookup || c.allow_name_lookup);
        }
    }

    #[test]
    fn grants_cannot_add_anything() {
        for g in [
            json!({ "dirs": ["/c"] }),
            json!({ "dirs": ["/"] }),
            json!({ "network": ["0.0.0.0/0"] }),
            json!({ "dirs": "/a" }),
            json!(["/a"]),
        ] {
            assert!(narrow(&mut ceiling(), &g).is_err(), "{g}");
        }
        let mut no_wasi = Policy::default();
        assert!(narrow(&mut no_wasi, &json!({ "dirs": ["/a"] })).is_err());
        assert!(narrow(&mut no_wasi, &json!({})).is_ok());
    }
}

/// `cargo kani -p hostbound-cli`: a request's limit never exceeds the
/// ceiling's, and a request without one keeps the ceiling's.
#[cfg(kani)]
mod proofs {
    #[kani::proof]
    fn lowering_never_raises() {
        let (ceiling, requested): (u64, Option<u64>) = (kani::any(), kani::any());
        let got = super::lower(ceiling, requested);
        assert!(got <= ceiling);
        match requested {
            None => assert_eq!(got, ceiling),
            Some(r) => assert!(got <= r && (got == r || got == ceiling)),
        }
    }
}
