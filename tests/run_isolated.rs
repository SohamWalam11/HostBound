//! `Sandbox::run_isolated`: this test binary is its own run worker.

use std::path::Path;
use std::time::Duration;

use hostbound::{Error, IsolatedOutcome, Policy, Preopen, RunWorkers, Sandbox, ViolationKind};

const SECS: Duration = Duration::from_secs(30);

/// Opens `data.txt` in the first preopen, copies up to 64 bytes of it to
/// stdout, and exits with the open's errno (0 on success).
const CAT: &str = r#"(module
  (import "wasi_snapshot_preview1" "path_open"
    (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 16) "data.txt")
  (func (export "_start") (local $e i32)
    (local.set $e (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 8)
      (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 8)))
    (if (local.get $e) (then (call $exit (local.get $e))))
    ;; iovec at 32: buf 128, len 64
    (i32.store (i32.const 32) (i32.const 128))
    (i32.store (i32.const 36) (i32.const 64))
    (drop (call $read (i32.load (i32.const 8)) (i32.const 32) (i32.const 1) (i32.const 40)))
    (i32.store (i32.const 36) (i32.load (i32.const 40)))
    (drop (call $write (i32.const 1) (i32.const 32) (i32.const 1) (i32.const 44)))
    (call $exit (i32.const 0))))"#;

fn main() {
    hostbound::compile_worker();
    let exe = std::env::current_exe().expect("test executable path");

    // 1. The policy crosses the process boundary: a preopen is usable, and
    // the guest's output comes back.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("data.txt"), b"hello from the host").unwrap();
    let mut policy = Policy::default();
    policy.enable_wasi().preopens.push(Preopen {
        host_path: dir.path().to_path_buf(),
        guest_path: "/".into(),
        read_only: true,
    });
    let sb: Sandbox = Sandbox::new(policy).unwrap();
    let r = sb
        .run_isolated(CAT.as_bytes(), "_start", b"", &exe, SECS)
        .unwrap();
    assert_eq!(r.outcome, IsolatedOutcome::Exited(0), "{r:?}");
    assert_eq!(r.stdout, b"hello from the host");
    assert!(
        r.fuel_consumed > 0 && r.peak_budget_bytes >= 65_536,
        "{r:?}"
    );
    if cfg!(windows) {
        assert!(
            r.confinement.contains(&"job object".to_owned()),
            "{:?}",
            r.confinement
        );
    }
    if cfg!(target_os = "linux") {
        assert!(
            r.confinement.contains(&"seccomp".to_owned()),
            "{:?}",
            r.confinement
        );
    }
    println!(
        "ok: preopen and stdout through the worker ({:?})",
        r.confinement
    );

    // 2. Without the preopen the same guest cannot open the file.
    let mut no_dir = Policy::default();
    no_dir.enable_wasi();
    let sb: Sandbox = Sandbox::new(no_dir).unwrap();
    let r = sb
        .run_isolated(CAT.as_bytes(), "_start", b"", &exe, SECS)
        .unwrap();
    assert!(
        matches!(r.outcome, IsolatedOutcome::Exited(c) if c != 0),
        "{r:?}"
    );
    println!("ok: no preopen, no file");

    // 3. Limits are enforced in the worker and reported as violations.
    let sb: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let r = sb
        .run_isolated(
            br#"(module (func (export "_start") (loop (br 0))))"#,
            "_start",
            b"",
            &exe,
            SECS,
        )
        .unwrap();
    assert!(
        matches!(&r.outcome, IsolatedOutcome::Violation { kind: ViolationKind::FuelExhausted, message } if message.contains("fuel")),
        "{r:?}"
    );
    println!("ok: fuel violation");

    // 4. Import checks and invalid modules.
    let r = sb
        .run_isolated(
            br#"(module (import "env" "x" (func)) (func (export "_start")))"#,
            "_start",
            b"",
            &exe,
            SECS,
        )
        .unwrap();
    assert!(
        matches!(
            r.outcome,
            IsolatedOutcome::Violation {
                kind: ViolationKind::ImportDenied,
                ..
            }
        ),
        "{r:?}"
    );
    let r = sb
        .run_isolated(b"\0asm\x01\0\0\0\xff", "_start", b"", &exe, SECS)
        .unwrap();
    assert!(matches!(r.outcome, IsolatedOutcome::Rejected(_)), "{r:?}");
    println!("ok: rejected modules");

    // 5. A worker that misses the deadline is killed and reported.
    let mut slow = String::from("(module (func (export \"_start\"))");
    for i in 0..20_000 {
        slow.push_str(&format!(
            "(func (export \"f{i}\") (result i32) (i32.const {i}))"
        ));
    }
    slow.push(')');
    let tight = Policy {
        timeout_ms: 10,
        ..Policy::default()
    };
    let sb: Sandbox = Sandbox::new(tight).unwrap();
    let r = sb
        .run_isolated(
            slow.as_bytes(),
            "_start",
            b"",
            &exe,
            Duration::from_millis(1),
        )
        .unwrap();
    assert!(
        matches!(&r.outcome, IsolatedOutcome::WorkerDied(m) if m.contains("deadline")),
        "{r:?}"
    );
    println!("ok: deadline kill");

    // 6. Host functions cannot cross the boundary; that is an error, not a run.
    let mut with_host = Policy::default();
    with_host.allow_host_import("host", "f");
    let sb: Sandbox = Sandbox::new(with_host).unwrap();
    let err = sb
        .run_isolated(
            br#"(module (func (export "_start")))"#,
            "_start",
            b"",
            &exe,
            SECS,
        )
        .unwrap_err();
    assert!(matches!(err, Error::Setup(m) if m.contains("host functions")));
    println!("ok: host functions refused");

    // 7. A program that is not a worker is not trusted.
    let not_worker = if cfg!(windows) { "hostname" } else { "true" };
    let sb: Sandbox = Sandbox::new(Policy::default()).unwrap();
    match sb.run_isolated(
        br#"(module (func (export "_start")))"#,
        "_start",
        b"",
        Path::new(not_worker),
        SECS,
    ) {
        Err(Error::Setup(_))
        | Ok(hostbound::IsolatedReport {
            outcome: IsolatedOutcome::WorkerDied(_),
            ..
        }) => {}
        other => panic!("non-worker accepted: {other:?}"),
    }
    println!("ok: non-worker rejected");

    // 8. Workers started ahead of time: each run gets its own worker, with
    // the policy and limits of a fresh one.
    assert!(matches!(RunWorkers::new(&exe, 0), Err(Error::Setup(_))));
    let workers = RunWorkers::new(&exe, 2).unwrap();
    let mut with_dir = Policy::default();
    with_dir.enable_wasi().preopens.push(Preopen {
        host_path: dir.path().to_path_buf(),
        guest_path: "/".into(),
        read_only: true,
    });
    let sb: Sandbox = Sandbox::new(with_dir).unwrap();
    // More runs than waiting workers, so some start while the pool refills.
    for _ in 0..5 {
        let r = sb
            .run_isolated_with(CAT.as_bytes(), "_start", b"", &workers, SECS)
            .unwrap();
        assert_eq!(r.outcome, IsolatedOutcome::Exited(0), "{r:?}");
        assert_eq!(r.stdout, b"hello from the host");
    }
    let quick = Policy {
        timeout_ms: 300,
        fuel: u64::MAX / 2,
        ..Policy::default()
    };
    let sb: Sandbox = Sandbox::new(quick).unwrap();
    let r = sb
        .run_isolated_with(
            br#"(module (func (export "_start") (loop (br 0))))"#,
            "_start",
            b"",
            &workers,
            SECS,
        )
        .unwrap();
    assert!(
        matches!(&r.outcome, IsolatedOutcome::Violation { kind, .. } if *kind == ViolationKind::Timeout),
        "{r:?}"
    );
    assert!(r.elapsed < Duration::from_secs(10), "{r:?}");
    drop(workers);
    println!("ok: runs in workers started ahead of time");
    println!("run_isolated: 8 passed");
}
