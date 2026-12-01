//! A plugin host: the guest reads a request on stdin, writes a response on
//! stdout, and may call one granted host function, `host.log`.
//!
//! This is the shape a tool such as a linter uses for third-party rules:
//! the tool serializes its input, runs the rule under a strict policy, and
//! parses stdout.
//!
//! ```text
//! cargo run --example plugin_host
//! ```

use hostbound::wasmtime::Caller;
use hostbound::{Outcome, Policy, Sandbox, SandboxState, read_guest_bytes};

/// A rule plugin, in WAT for a self-contained example. A real plugin is
/// any `wasm32-wasip1` binary; with Rust:
/// `cargo build --target wasm32-wasip1 --release`.
///
/// It logs a line through the host, then echoes stdin as its finding.
const RULE: &str = r#"(module
  (import "host" "log" (func $log (param i32 i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 2048) "rule started")
  (func (export "_start")
    (call $log (i32.const 2048) (i32.const 12))
    (i32.store (i32.const 0) (i32.const 64))
    (i32.store (i32.const 4) (i32.const 1024))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store (i32.const 4) (i32.load (i32.const 8)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;

/// Host state: log lines the plugin sent.
#[derive(Default)]
struct PluginLog {
    lines: Vec<String>,
}

/// Most log lines one plugin run may keep.
const MAX_LOG_LINES: usize = 100;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut policy = Policy {
        timeout_ms: 2_000,
        max_hostcall_bytes: 4096,
        ..Policy::default()
    };
    policy.enable_wasi(); // stdio only: no files, no env, no network
    policy.allow_host_import("host", "log");

    let mut sandbox = Sandbox::<PluginLog>::new(policy)?;
    sandbox.host_fn(
        "host",
        "log",
        |mut caller: Caller<'_, SandboxState<PluginLog>>, ptr: u32, len: u32| {
            let bytes = read_guest_bytes(&mut caller, ptr, len)?;
            let state = caller.data_mut();
            if state.data().lines.len() < MAX_LOG_LINES {
                // Kept until the run ends, so charge it to the budget.
                state.charge(bytes.len() as u64)?;
                let line = String::from_utf8_lossy(&bytes).into_owned();
                state.data_mut().lines.push(line);
            }
            Ok(())
        },
    )?;

    let rule = sandbox.compile(RULE.as_bytes())?;
    let request = br#"{"file":"launch/robot.launch.py","param":"use_sim_time"}"#;
    let report = sandbox.run(&rule, "_start", request, PluginLog::default())?;

    match &report.outcome {
        Outcome::Exited(0) => {}
        other => return Err(format!("plugin failed: {other:?}").into()),
    }
    println!("plugin log: {:?}", report.data.lines);
    println!("response:   {}", String::from_utf8_lossy(&report.stdout));
    println!(
        "cost:       {} fuel, {} budget bytes, {:?}",
        report.fuel_consumed, report.peak_budget_bytes, report.elapsed
    );
    Ok(())
}
