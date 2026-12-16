//! Per-run disk quotas: `max_bytes_written` and `max_files_created`.

#![allow(clippy::field_reassign_with_default)]

use std::path::Path;

use hostbound::{Outcome, Policy, Preopen, Sandbox};

const EDQUOT: i32 = 19;

fn policy(dir: &Path, bytes: u64, files: u64) -> Policy {
    let mut p = Policy::default();
    let w = p.enable_wasi();
    w.preopens = vec![Preopen {
        host_path: dir.to_path_buf(),
        guest_path: "/sandbox".into(),
        read_only: false,
    }];
    w.max_bytes_written = bytes;
    w.max_files_created = files;
    p
}

fn exit_code(p: Policy, wat: &str) -> i32 {
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox.compile(wat.as_bytes()).unwrap();
    match sandbox.run(&m, "_start", b"", ()).unwrap().outcome {
        Outcome::Exited(c) => c,
        other => panic!("{other:?}"),
    }
}

/// Opens "f" in fd 3 (creating it) into fd slot at 8, then writes `len`
/// bytes from 1024 three times with the given call, and exits with
/// errno1 * 10000 + errno2 * 100 + errno3.
fn three_writes(call: &str, len: u32) -> String {
    let write = match call {
        "fd_write" => {
            "(call $w (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12))"
        }
        _ => {
            "(call $pw (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i64.const 0) (i32.const 12))"
        }
    };
    format!(
        r#"(module
             (import "wasi_snapshot_preview1" "path_open"
               (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
             (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
             (import "wasi_snapshot_preview1" "fd_pwrite" (func $pw (param i32 i32 i32 i64 i32) (result i32)))
             (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
             (memory (export "memory") 1)
             (data (i32.const 16) "f")
             (func (export "_start") (local $a i32) (local $b i32)
               (i32.store (i32.const 0) (i32.const 1024))
               (i32.store (i32.const 4) (i32.const {len}))
               (if (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 1)
                     (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8))
                 (then unreachable))
               (local.set $a {write})
               (local.set $b {write})
               (call $exit (i32.add (i32.add (i32.mul (local.get $a) (i32.const 10000))
                 (i32.mul (local.get $b) (i32.const 100))) {write}))))"#
    )
}

#[test]
fn writes_stop_exactly_at_the_byte_quota() {
    for call in ["fd_write", "fd_pwrite"] {
        let dir = tempfile::tempdir().unwrap();
        // 10 + 10 fit in 20; the third write does not, and writes nothing.
        let code = exit_code(policy(dir.path(), 20, 10), &three_writes(call, 10));
        assert_eq!(code, EDQUOT, "{call}");
        let size = std::fs::metadata(dir.path().join("f")).unwrap().len();
        let expected = if call == "fd_write" { 20 } else { 10 };
        assert_eq!(size, expected, "{call}");
    }
}

#[test]
fn a_write_larger_than_what_is_left_is_refused_whole() {
    let dir = tempfile::tempdir().unwrap();
    let code = exit_code(policy(dir.path(), 25, 10), &three_writes("fd_write", 10));
    assert_eq!(code, EDQUOT);
    assert_eq!(std::fs::metadata(dir.path().join("f")).unwrap().len(), 20);
}

#[test]
fn stdout_does_not_count_against_the_quota() {
    let dir = tempfile::tempdir().unwrap();
    let wat = r#"(module
      (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (func (export "_start")
        (i32.store (i32.const 0) (i32.const 1024))
        (i32.store (i32.const 4) (i32.const 100))
        (call $exit (call $w (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))))"#;
    assert_eq!(exit_code(policy(dir.path(), 0, 0), wat), 0);
}

/// Moving a file onto fd 1 does not turn its writes into uncounted stdout.
#[test]
fn renumbering_a_file_onto_stdout_does_not_bypass_the_quota() {
    let dir = tempfile::tempdir().unwrap();
    let wat = r#"(module
      (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_renumber" (func $renumber (param i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (data (i32.const 16) "f")
      (func (export "_start")
        (i32.store (i32.const 0) (i32.const 1024))
        (i32.store (i32.const 4) (i32.const 100))
        (if (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 1)
              (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8))
          (then unreachable))
        (if (call $renumber (i32.load (i32.const 8)) (i32.const 1)) (then unreachable))
        (call $exit (call $w (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))))"#;
    assert_eq!(exit_code(policy(dir.path(), 50, 10), wat), EDQUOT);
    assert_eq!(std::fs::metadata(dir.path().join("f")).unwrap().len(), 0);
}

/// The quota remembers which descriptors are files. Writing to stdout first
/// makes it remember descriptor 1 as not a file; renumbering a file onto 1
/// must make it forget that.
#[test]
fn a_remembered_descriptor_is_forgotten_when_renumbered() {
    let dir = tempfile::tempdir().unwrap();
    let wat = r#"(module
      (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_renumber" (func $renumber (param i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (data (i32.const 16) "f")
      (func (export "_start")
        (i32.store (i32.const 0) (i32.const 1024))
        (i32.store (i32.const 4) (i32.const 100))
        (if (call $w (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)) (then unreachable))
        (if (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 1)
              (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8))
          (then unreachable))
        (if (call $renumber (i32.load (i32.const 8)) (i32.const 1)) (then unreachable))
        (call $exit (call $w (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))))"#;
    assert_eq!(exit_code(policy(dir.path(), 50, 10), wat), EDQUOT);
    assert_eq!(std::fs::metadata(dir.path().join("f")).unwrap().len(), 0);
}

#[test]
fn file_creation_stops_at_the_file_quota_and_reopening_is_free() {
    let dir = tempfile::tempdir().unwrap();
    // Creates a, b, c (c is over a quota of 2), then reopens a with O_CREAT.
    let wat = r#"(module
      (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_create_directory"
        (func $mkdir (param i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (data (i32.const 16) "abcd")
      (func $create (param $name i32) (result i32)
        (call $open (i32.const 3) (i32.const 0) (local.get $name) (i32.const 1)
          (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
      (func (export "_start")
        (if (call $create (i32.const 16)) (then unreachable))
        (if (call $create (i32.const 17)) (then unreachable))
        (if (i32.ne (call $create (i32.const 18)) (i32.const 19)) (then unreachable))
        (if (i32.ne (call $mkdir (i32.const 3) (i32.const 19) (i32.const 1)) (i32.const 19))
          (then unreachable))
        (call $exit (call $create (i32.const 16)))))"#;
    assert_eq!(exit_code(policy(dir.path(), 0, 2), wat), 0);
    let mut names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["a", "b"]);
}

#[test]
fn growing_a_file_by_truncation_counts_as_writing() {
    let dir = tempfile::tempdir().unwrap();
    let wat = r#"(module
      (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_filestat_set_size"
        (func $size (param i32 i64) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (data (i32.const 16) "f")
      (func (export "_start")
        (if (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 1)
              (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8))
          (then unreachable))
        (if (call $size (i32.load (i32.const 8)) (i64.const 1000)) (then unreachable))
        (call $exit (call $size (i32.load (i32.const 8)) (i64.const 1073741824)))))"#;
    assert_eq!(exit_code(policy(dir.path(), 1000, 10), wat), EDQUOT);
    assert_eq!(std::fs::metadata(dir.path().join("f")).unwrap().len(), 1000);
}

#[test]
fn defaults_are_64_mib_and_1000_files() {
    let mut p = Policy::default();
    let w = p.enable_wasi();
    assert_eq!(w.max_bytes_written, 64 * 1024 * 1024);
    assert_eq!(w.max_files_created, 1_000);
}
