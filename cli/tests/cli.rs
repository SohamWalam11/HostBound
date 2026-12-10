//! End-to-end checks of the `hostbound` binary.

use std::io::Write;
use std::process::{Command, Stdio};

fn hostbound() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hostbound"))
}

fn module(dir: &tempfile::TempDir, name: &str, wat: &str) -> std::path::PathBuf {
    let p = dir.path().join(name);
    std::fs::write(&p, wat::parse_str(wat).unwrap()).unwrap();
    p
}

/// Echoes stdin to stdout (WASI preview 1), then exits with code 3.
const ECHO: &str = r#"(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 100))
    (i32.store (i32.const 4) (i32.const 64))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store (i32.const 4) (i32.load (i32.const 8)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $exit (i32.const 3))))"#;

#[test]
fn run_passes_stdio_and_the_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let m = module(&dir, "echo.wasm", ECHO);
    let mut child = hostbound()
        .args(["run", "--wasi"])
        .arg(&m)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"hello").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert_eq!(out.stdout, b"hello");
    assert!(String::from_utf8_lossy(&out.stderr).contains("exited 3"));
}

#[test]
fn run_reports_a_policy_stop_with_exit_125() {
    let dir = tempfile::tempdir().unwrap();
    let m = module(
        &dir,
        "spin.wasm",
        r#"(module (func (export "_start") (loop (br 0))))"#,
    );
    let out = hostbound()
        .args(["run", "--fuel", "100000"])
        .arg(&m)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("stopped"));
}

#[test]
fn run_rejects_a_module_whose_imports_are_not_granted() {
    let dir = tempfile::tempdir().unwrap();
    let m = module(&dir, "bad.wasm", ECHO);
    // No --wasi: the WASI imports are denied before anything runs.
    let out = hostbound()
        .arg("run")
        .arg(&m)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("module rejected"));
}

#[test]
fn policy_round_trips_through_toml() {
    let dir = tempfile::tempdir().unwrap();
    let out = hostbound().arg("policy").output().unwrap();
    assert!(out.status.success());
    let file = dir.path().join("policy.toml");
    std::fs::write(&file, &out.stdout).unwrap();
    let m = module(&dir, "empty.wasm", r#"(module (func (export "_start")))"#);
    let run = hostbound()
        .args(["run", "--policy"])
        .arg(&file)
        .arg(&m)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(0), "{run:?}");
}

#[test]
fn audit_contains_every_hostile_guest() {
    let out = hostbound().arg("audit").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("22 of 22 contained"), "{text}");
}

const PATH_OPEN: &str = r#"(import "wasi_snapshot_preview1" "path_open" (func (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))"#;

#[test]
fn infer_prints_a_policy_that_admits_the_module() {
    let dir = tempfile::tempdir().unwrap();
    let m = module(&dir, "echo.wasm", ECHO);
    let out = hostbound().arg("infer").arg(&m).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("stdio"), "{text}");
    let policy = dir.path().join("policy.toml");
    std::fs::write(&policy, &text).unwrap();
    let run = hostbound()
        .args(["run", "--policy"])
        .arg(&policy)
        .arg(&m)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(3), "{run:?}");
}

#[test]
fn diff_flags_a_new_filesystem_import() {
    let dir = tempfile::tempdir().unwrap();
    let old = module(&dir, "old.wasm", ECHO);
    let new_wat = ECHO.replacen("(memory", &format!("{PATH_OPEN}\n  (memory"), 1);
    let new = module(&dir, "new.wasm", &new_wat);
    let out = hostbound()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("+ filesystem"), "{text}");
    assert!(
        text.contains("new capability: filesystem (sensitive)"),
        "{text}"
    );
    let same = hostbound()
        .arg("diff")
        .arg(&old)
        .arg(&old)
        .output()
        .unwrap();
    assert_eq!(same.status.code(), Some(0), "{same:?}");
}

#[test]
fn mcp_runs_wasm_with_the_servers_limits() {
    let mut child = hostbound()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let spin = r#"(module (func (export "_start") (loop (br 0))))"#;
    let requests = [
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_wasm","arguments":{"wat":ECHO,"stdin":"hi"}}}),
        // Asking for more fuel than the server allows does not raise the limit.
        serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_wasm","arguments":{"wat":spin,"fuel":u64::MAX}}}),
        serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"inspect_wasm","arguments":{"wat":ECHO}}}),
        serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run_wasm","arguments":{"wat":"(module"}}}),
    ];
    {
        let mut stdin = child.stdin.take().unwrap();
        for r in &requests {
            writeln!(stdin, "{r}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let replies: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 6, "{replies:?}"); // no reply to the notification
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "hostbound");
    let tools: Vec<&str> = replies[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(tools, ["run_wasm", "inspect_wasm"]);
    let echo = &replies[2]["result"]["structuredContent"];
    assert_eq!(echo["exit_code"], 3, "{echo}");
    assert_eq!(echo["stdout"], "hi");
    let spin = &replies[3]["result"];
    assert_eq!(spin["structuredContent"]["status"], "stopped", "{spin}");
    assert_eq!(spin["isError"], true);
    assert!(
        replies[4]["result"]["structuredContent"]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("stdio"))
    );
    assert_eq!(replies[5]["result"]["isError"], true, "{}", replies[5]);
}
