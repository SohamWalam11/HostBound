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
//! Messages are JSON-RPC 2.0, one per line, as in the MCP stdio transport.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use hostbound::{CompileWorker, Outcome, Policy, RunReport, Sandbox, infer};
use serde_json::{Value, json};

/// Protocol versions this server speaks, newest first.
const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
/// Compiles per worker process before it is replaced.
const WORKER_COMPILES: u32 = 256;
/// Largest request line accepted, so a client cannot make the server buffer
/// without bound.
const MAX_LINE_BYTES: usize = 64 * 1024 * 1024;

pub struct Server {
    ceiling: Policy,
    worker: CompileWorker,
    compile_timeout: Duration,
}

impl Server {
    pub fn new(ceiling: Policy, program: PathBuf, compile_timeout: Duration) -> Self {
        Self {
            ceiling,
            worker: CompileWorker::new(program, WORKER_COMPILES),
            compile_timeout,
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
            "tools/list" => Ok(json!({ "tools": tools() })),
            "tools/call" => self.call(&params),
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => error(id, code, &message),
        })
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

    /// The ceiling policy, lowered by the request's limits.
    fn request_policy(&self, args: &Value) -> Result<Policy, String> {
        let mut p = self.ceiling.clone();
        if let Some(fuel) = u64_arg(args, "fuel")? {
            p.fuel = p.fuel.min(fuel);
        }
        if let Some(t) = u64_arg(args, "timeout_ms")? {
            p.timeout_ms = p.timeout_ms.min(t.max(1));
        }
        if let Some(m) = u64_arg(args, "memory_mib")? {
            p.memory_budget_bytes = p.memory_budget_bytes.min(m.saturating_mul(1024 * 1024));
        }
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
        Ok(p)
    }

    fn run_wasm(&self, args: &Value) -> Result<Value, String> {
        let bytes = module_bytes(args)?;
        let stdin = args
            .get("stdin")
            .and_then(Value::as_str)
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        let policy = self.request_policy(args)?;
        let entry = args
            .get("entry")
            .and_then(Value::as_str)
            .unwrap_or("_start");
        let sandbox: Sandbox = Sandbox::new(policy).map_err(|e| e.to_string())?;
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
        Ok(run_result(&report))
    }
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

fn u64_arg(args: &Value, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("`{key}` must be a non-negative integer")),
    }
}

fn run_result(r: &RunReport<()>) -> Value {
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
    if !stdout.is_empty() {
        text.push_str(&format!("\n--- stdout ---\n{stdout}"));
    }
    if !stderr.is_empty() {
        text.push_str(&format!("\n--- stderr ---\n{stderr}"));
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
        },
        "isError": exit_code != Some(0),
    })
}

fn inspect_wasm(args: &Value) -> Result<Value, String> {
    let bytes = module_bytes(args)?;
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
    text.push_str("\nleast-privilege policy:\n");
    text.push_str(&policy);
    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": {
            "component": caps.component,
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
