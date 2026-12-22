//! Behavior of the sandbox beyond the hostile suite.

#![allow(clippy::field_reassign_with_default)]

use std::time::Duration;

use hostbound::wasmtime::Caller;
use hostbound::{
    Error, Outcome, Policy, Preopen, Sandbox, SandboxState, Violation, ViolationKind,
    read_guest_bytes,
};

fn wasi() -> Policy {
    let mut p = Policy::default();
    p.timeout_ms = 2_000;
    p.enable_wasi();
    p
}

fn kind(outcome: &Outcome) -> Option<ViolationKind> {
    match outcome {
        Outcome::Violation(v) => Some(v.kind()),
        _ => None,
    }
}

/// Echoes stdin to stdout, then exits with code 3.
const ECHO: &str = r#"(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 64))
    (i32.store (i32.const 4) (i32.const 1024))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store (i32.const 4) (i32.load (i32.const 8)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $exit (i32.const 3))))"#;

#[test]
fn stdin_stdout_and_exit_code() {
    let sandbox: Sandbox = Sandbox::new(wasi()).unwrap();
    let m = sandbox.compile(ECHO.as_bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"hello plugin", ()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(3)), "{:?}", r.outcome);
    assert_eq!(r.stdout, b"hello plugin");
    assert!(!r.stdout_truncated);
    assert!(r.fuel_consumed > 0);
}

#[test]
fn stdout_is_capped() {
    let mut p = wasi();
    p.stdout_limit_bytes = 5;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox.compile(ECHO.as_bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"hello plugin", ()).unwrap();
    assert!(r.stdout.len() <= 5);
    assert!(r.stdout_truncated);
}

#[test]
fn runs_do_not_share_state() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let m = sandbox
        .compile(br#"(module (memory 2) (func (export "_start")))"#)
        .unwrap();
    let a = sandbox.run(&m, "_start", b"", ()).unwrap();
    let b = sandbox.run(&m, "_start", b"", ()).unwrap();
    assert_eq!(a.peak_budget_bytes, 2 * 65536);
    assert_eq!(b.peak_budget_bytes, a.peak_budget_bytes);
}

#[test]
fn import_denial_lists_every_import() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let err = sandbox
        .compile(
            br#"(module
                 (import "env" "a" (func))
                 (import "env" "b" (func))
                 (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32))))"#,
        )
        .err()
        .unwrap();
    let Error::Violation(Violation::ImportDenied(list)) = err else {
        panic!("wrong error: {err}");
    };
    let names: Vec<_> = list.iter().map(|d| (d.name.as_str(), d.reason)).collect();
    assert_eq!(
        names,
        [
            ("a", "not granted by policy"),
            ("b", "not granted by policy"),
            ("fd_write", "WASI is disabled by policy"),
        ]
    );
}

#[test]
fn granted_but_unregistered_import_is_denied() {
    let mut p = Policy::default();
    p.allow_host_import("env", "log");
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let err = sandbox
        .compile(br#"(module (import "env" "log" (func)))"#)
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("no host function registered"),
        "{err}"
    );
}

#[test]
fn registered_but_ungranted_import_is_denied() {
    let mut sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    sandbox.host_fn("env", "log", || {}).unwrap();
    let err = sandbox
        .compile(br#"(module (import "env" "log" (func)))"#)
        .err()
        .unwrap();
    assert_eq!(err.violation_kind(), Some(ViolationKind::ImportDenied));
}

#[test]
fn denied_wasi_function_is_rejected() {
    let mut p = wasi();
    p.enable_wasi()
        .denied_functions
        .insert("path_open".to_owned());
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let err = sandbox
        .compile(
            br#"(module (import "wasi_snapshot_preview1" "path_open"
                 (func (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32))))"#,
        )
        .err()
        .unwrap();
    assert!(err.to_string().contains("denied by policy"), "{err}");
}

#[test]
fn unknown_wasi_function_is_rejected_before_running() {
    let sandbox: Sandbox = Sandbox::new(wasi()).unwrap();
    let err = sandbox
        .compile(br#"(module (import "wasi_snapshot_preview1" "no_such_call" (func)))"#)
        .err()
        .unwrap();
    assert!(err.to_string().contains("unknown WASI function"), "{err}");
}

#[test]
fn reserved_module_name_cannot_be_registered() {
    let mut sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    assert!(matches!(
        sandbox.host_fn("wasi_snapshot_preview1", "fd_write", || {}),
        Err(Error::Setup(_))
    ));
}

#[test]
fn invalid_policy_is_rejected() {
    let p = Policy {
        fuel: 0,
        ..Policy::default()
    };
    assert!(matches!(Sandbox::<()>::new(p), Err(Error::Policy(_))));
}

#[test]
fn missing_entry_is_an_error() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let m = sandbox.compile(br#"(module)"#).unwrap();
    assert!(matches!(
        sandbox.run(&m, "_start", b"", ()),
        Err(Error::Entry(_))
    ));
}

#[test]
fn wrong_entry_signature_is_an_error() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let m = sandbox
        .compile(br#"(module (func (export "_start") (param i32)))"#)
        .unwrap();
    assert!(matches!(
        sandbox.run(&m, "_start", b"", ()),
        Err(Error::Entry(_))
    ));
}

#[test]
fn timeout_is_enforced_close_to_the_limit() {
    let mut p = Policy::default();
    p.timeout_ms = 200;
    p.fuel = u64::MAX;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox
        .compile(br#"(module (func (export "_start") (loop (br 0))))"#)
        .unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    assert_eq!(kind(&r.outcome), Some(ViolationKind::Timeout));
    assert!(r.elapsed < Duration::from_millis(700), "{:?}", r.elapsed);
}

#[test]
fn fuel_limit_is_reported() {
    let mut p = Policy::default();
    p.fuel = 10_000;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox
        .compile(br#"(module (func (export "_start") (loop (br 0))))"#)
        .unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    assert!(matches!(
        r.outcome,
        Outcome::Violation(Violation::FuelExhausted { limit: 10_000 })
    ));
    assert_eq!(r.fuel_consumed, 10_000);
}

#[test]
fn module_size_limit_applies_before_compiling() {
    let mut p = Policy::default();
    p.max_module_bytes = 7; // `(module)` is 8 bytes
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    assert_eq!(
        sandbox
            .compile(br#"(module)"#)
            .err()
            .and_then(|e| e.violation_kind()),
        Some(ViolationKind::ModuleTooLarge)
    );
}

#[test]
fn malformed_module_is_invalid() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    assert!(matches!(
        sandbox.compile(b"\0asm\x01\0\0\0\x05"),
        Err(Error::InvalidModule(_))
    ));
}

/// Guest that calls `env.keep(n)` with 1 MiB forever, after declaring
/// `pages` of memory.
fn keeper(pages: u32) -> String {
    format!(
        r#"(module
             (import "env" "keep" (func $keep (param i32)))
             (memory (export "memory") {pages})
             (func (export "_start") (loop (call $keep (i32.const 1048576)) (br 0))))"#
    )
}

/// Host state that remembers what it kept for the guest.
#[derive(Default)]
struct Kept {
    chunks: Vec<Vec<u8>>,
}

fn keeper_sandbox(budget: u64) -> Sandbox<Kept> {
    let mut p = Policy::default();
    p.memory_budget_bytes = budget;
    p.allow_host_import("env", "keep");
    let mut sandbox = Sandbox::<Kept>::new(p).unwrap();
    sandbox
        .host_fn(
            "env",
            "keep",
            |mut caller: Caller<'_, SandboxState<Kept>>,
             n: u32|
             -> hostbound::wasmtime::Result<()> {
                caller.data_mut().charge(u64::from(n))?;
                caller
                    .data_mut()
                    .data_mut()
                    .chunks
                    .push(vec![0; n as usize]);
                Ok(())
            },
        )
        .unwrap();
    sandbox
}

#[test]
fn host_allocations_are_charged_to_the_budget() {
    let sandbox = keeper_sandbox(8 << 20);
    let m = sandbox.compile(keeper(1).as_bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"", Kept::default()).unwrap();
    assert_eq!(kind(&r.outcome), Some(ViolationKind::MemoryBudget));
    // 64 KiB of guest memory + 7 chunks of 1 MiB fit in 8 MiB; the 8th does not.
    assert_eq!(r.data.chunks.len(), 7);
    assert!(r.peak_budget_bytes <= 8 << 20);
}

#[test]
fn guest_memory_and_host_allocations_share_one_budget() {
    // Each alone fits in 8 MiB: 6 MiB of guest memory, and 7 MiB of host
    // chunks. Together they do not, so the host stops after 2 chunks.
    let sandbox = keeper_sandbox(8 << 20);
    let m = sandbox.compile(keeper(96).as_bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"", Kept::default()).unwrap();
    assert_eq!(kind(&r.outcome), Some(ViolationKind::MemoryBudget));
    assert_eq!(r.data.chunks.len(), 2);
}

#[test]
fn read_guest_bytes_respects_hostcall_limit() {
    let mut p = Policy::default();
    p.max_hostcall_bytes = 16;
    p.allow_host_import("env", "send");
    let mut sandbox = Sandbox::<Vec<u8>>::new(p).unwrap();
    sandbox
        .host_fn(
            "env",
            "send",
            |mut caller: Caller<'_, SandboxState<Vec<u8>>>, ptr: u32, len: u32| {
                let bytes = read_guest_bytes(&mut caller, ptr, len)?;
                caller.data_mut().data_mut().extend(bytes);
                Ok(())
            },
        )
        .unwrap();
    let send = |len: u32| {
        format!(
            r#"(module (import "env" "send" (func $send (param i32 i32)))
                 (memory (export "memory") 1) (data (i32.const 0) "0123456789abcdef!")
                 (func (export "_start") (call $send (i32.const 0) (i32.const {len}))))"#
        )
    };
    let ok = sandbox.compile(send(16).as_bytes()).unwrap();
    let r = sandbox.run(&ok, "_start", b"", Vec::new()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(0)));
    assert_eq!(r.data, b"0123456789abcdef");

    let big = sandbox.compile(send(17).as_bytes()).unwrap();
    let r = sandbox.run(&big, "_start", b"", Vec::new()).unwrap();
    assert!(matches!(
        r.outcome,
        Outcome::Violation(Violation::HostcallTooLarge {
            limit: 16,
            requested: Some(17)
        })
    ));
    assert!(r.data.is_empty());
}

#[test]
fn read_only_preopen_refuses_writes() {
    let dir = tempfile::tempdir().unwrap();
    let mut p = wasi();
    p.enable_wasi().preopens = vec![Preopen {
        host_path: dir.path().to_path_buf(),
        guest_path: "/ro".into(),
        read_only: true,
    }];
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    // path_open with O_CREAT (1) and fd_write right; exit 1 if it worked.
    let m = sandbox
        .compile(
            br#"(module
                 (import "wasi_snapshot_preview1" "path_open"
                   (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
                 (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                 (memory (export "memory") 1)
                 (data (i32.const 16) "new.txt")
                 (func (export "_start")
                   (call $exit (i32.eqz (call $open (i32.const 3) (i32.const 0) (i32.const 16)
                     (i32.const 7) (i32.const 1) (i64.const 64) (i64.const 0) (i32.const 0)
                     (i32.const 8))))))"#,
        )
        .unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
    assert!(!dir.path().join("new.txt").exists());
}

#[test]
fn missing_preopen_dir_is_a_setup_error() {
    let mut p = wasi();
    p.enable_wasi().preopens = vec![Preopen {
        host_path: "definitely/not/here".into(),
        guest_path: "/x".into(),
        read_only: true,
    }];
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox
        .compile(br#"(module (func (export "_start")))"#)
        .unwrap();
    assert!(matches!(
        sandbox.run(&m, "_start", b"", ()),
        Err(Error::Setup(_))
    ));
}

#[test]
fn host_environment_is_not_inherited() {
    let sandbox: Sandbox = Sandbox::new(wasi()).unwrap();
    // Exits with the number of environment variables the guest can see.
    let m = sandbox
        .compile(
            br#"(module
                 (import "wasi_snapshot_preview1" "environ_sizes_get"
                   (func $sizes (param i32 i32) (result i32)))
                 (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                 (memory (export "memory") 1)
                 (func (export "_start")
                   (drop (call $sizes (i32.const 0) (i32.const 4)))
                   (call $exit (i32.load (i32.const 0)))))"#,
        )
        .unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
}

#[test]
fn run_inside_tokio_returns_error_not_panic() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let m = sandbox
        .compile(br#"(module (func (export "_start")))"#)
        .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        assert!(matches!(
            sandbox.run(&m, "_start", b"", ()),
            Err(Error::Setup(_))
        ));
        let r = sandbox.run_async(&m, "_start", b"", ()).await.unwrap();
        assert!(matches!(r.outcome, Outcome::Exited(0)));
    });
}

#[test]
fn sandbox_is_shared_across_threads() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let m = sandbox
        .compile(br#"(module (func (export "_start") (loop (br 0))))"#)
        .unwrap();
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| s.spawn(|| sandbox.run(&m, "_start", b"", ()).unwrap()))
            .collect();
        for h in handles {
            let r = h.join().unwrap();
            assert_eq!(kind(&r.outcome), Some(ViolationKind::FuelExhausted));
        }
    });
}

/// A guest looping on host calls burns little fuel per call, so fuel yields
/// alone let it run long past its deadline (a second, on Windows CI). The
/// call hook refuses host calls after the deadline instead.
#[test]
fn host_call_loops_stop_at_the_deadline() {
    let guest = hostbound::hostile::guests()
        .iter()
        .find(|g| g.id == "stdout-flood")
        .unwrap();
    let mut p = wasi();
    p.timeout_ms = 200;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let module = sandbox.compile(&guest.bytes()).unwrap();
    let report = sandbox.run(&module, "_start", b"", ()).unwrap();
    assert_eq!(kind(&report.outcome), Some(ViolationKind::Timeout));
    assert!(
        report.elapsed < Duration::from_millis(500),
        "stopped after {:?}",
        report.elapsed
    );
}
