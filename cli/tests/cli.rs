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
