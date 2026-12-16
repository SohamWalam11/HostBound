//! The optional speed modes (`instance_pool`, `cpu_limit = Epoch`,
//! `compiler = Winch`) must keep every limit and outcome of the default.

#![allow(clippy::field_reassign_with_default)]

use std::time::{Duration, Instant};

use hostbound::{CpuLimit, Outcome, Policy, Preopen, Sandbox, ViolationKind, hostile};

/// Sums 0..1_000_000 and exits with `sum mod 64`.
const COMPUTE: &str = r#"(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start") (local $i i32) (local $s i32)
    (loop $l
      (local.set $s (i32.add (local.get $s) (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 1000000))))
    (call $exit (i32.and (local.get $s) (i32.const 63)))))"#;

const LOOP: &str = r#"(module (func (export "_start") (loop (br 0))))"#;

fn base() -> Policy {
    let mut p = Policy::default();
    p.timeout_ms = 1_000;
    p
}

fn wasi(dir: &std::path::Path, mut p: Policy) -> Policy {
    let w = p.enable_wasi();
    w.args = vec!["guest".into()];
    w.preopens = vec![Preopen {
        host_path: dir.to_path_buf(),
        guest_path: "/sandbox".into(),
        read_only: false,
    }];
    p
}

fn audit(p: Policy) {
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let report = hostile::audit(&sandbox, || ());
    println!("{report}");
    assert!(report.passed(), "{report}");
}

fn pooled(mut p: Policy) -> Policy {
    p.instance_pool = 4;
    p
}

fn epoch(mut p: Policy) -> Policy {
    p.cpu_limit = CpuLimit::Epoch;
    p
}

#[test]
fn pool_contains_every_guest() {
    audit(pooled(base()));
    let dir = tempfile::tempdir().unwrap();
    audit(wasi(dir.path(), pooled(base())));
}

#[test]
fn epoch_contains_every_guest() {
    audit(epoch(base()));
    let dir = tempfile::tempdir().unwrap();
    audit(wasi(dir.path(), epoch(base())));
}

#[test]
fn pool_and_epoch_together_contain_every_guest() {
    let dir = tempfile::tempdir().unwrap();
    audit(wasi(dir.path(), epoch(pooled(base()))));
}

#[cfg(feature = "winch")]
#[test]
fn winch_contains_every_guest() {
    let mut p = base();
    p.compiler = hostbound::Compiler::Winch;
    audit(p.clone());
    let dir = tempfile::tempdir().unwrap();
    audit(wasi(dir.path(), p));
}

/// The pool changes where memory comes from, not what a run computes or
/// how much fuel it uses.
#[test]
fn pool_gives_the_same_result_and_fuel() {
    let dir = tempfile::tempdir().unwrap();
    let plain: Sandbox = Sandbox::new(wasi(dir.path(), base())).unwrap();
    let pool: Sandbox = Sandbox::new(wasi(dir.path(), pooled(base()))).unwrap();
    let a = plain.run(
        &plain.compile(COMPUTE.as_bytes()).unwrap(),
        "_start",
        b"",
        (),
    );
    let b = pool.run(
        &pool.compile(COMPUTE.as_bytes()).unwrap(),
        "_start",
        b"",
        (),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(matches!(a.outcome, Outcome::Exited(_)), "{:?}", a.outcome);
    assert_eq!(format!("{:?}", a.outcome), format!("{:?}", b.outcome));
    assert_eq!(a.fuel_consumed, b.fuel_consumed);
    assert_eq!(a.peak_budget_bytes, b.peak_budget_bytes);
}

/// More concurrent runs than slots: the extra runs wait, none fails.
#[test]
fn runs_beyond_the_pool_wait_for_a_slot() {
    let dir = tempfile::tempdir().unwrap();
    let mut p = wasi(dir.path(), base());
    p.instance_pool = 2;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox.compile(COMPUTE.as_bytes()).unwrap();
    std::thread::scope(|s| {
        let runs: Vec<_> = (0..8)
            .map(|_| s.spawn(|| sandbox.run(&m, "_start", b"", ()).unwrap().outcome))
            .collect();
        for r in runs {
            let outcome = r.join().unwrap();
            assert!(matches!(outcome, Outcome::Exited(_)), "{outcome:?}");
        }
    });
}

/// A module the pool cannot hold still runs, and the limiter reports it as
/// it does without a pool.
#[test]
fn modules_the_pool_cannot_hold_keep_their_outcome() {
    let wat = r#"(module (memory 30000) (func (export "_start")))"#;
    for p in [base(), pooled(base())] {
        let sandbox: Sandbox = Sandbox::new(p).unwrap();
        let r = sandbox
            .run(&sandbox.compile(wat.as_bytes()).unwrap(), "_start", b"", ())
            .unwrap();
        assert!(
            matches!(&r.outcome, Outcome::Violation(v) if v.kind() == ViolationKind::MemoryBudget),
            "{:?}",
            r.outcome
        );
    }
}

/// Host functions registered after the pool was built still work.
#[test]
fn pool_with_host_functions() {
    let mut p = pooled(base());
    p.allow_host_import("env", "tick");
    let mut sandbox = Sandbox::<u32>::new(p).unwrap();
    sandbox
        .host_fn(
            "env",
            "tick",
            |mut c: hostbound::wasmtime::Caller<'_, hostbound::SandboxState<u32>>| {
                *c.data_mut().data_mut() += 1;
            },
        )
        .unwrap();
    let m = sandbox
        .compile(br#"(module (import "env" "tick" (func $t)) (func (export "_start") (call $t) (call $t)))"#)
        .unwrap();
    let r = sandbox.run(&m, "_start", b"", 0).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
    assert_eq!(r.data, 2);
}

/// Under epoch, a runaway guest stops at the timeout and no fuel is counted.
#[test]
fn epoch_stops_a_loop_at_the_timeout() {
    let mut p = epoch(base());
    p.timeout_ms = 300;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox.compile(LOOP.as_bytes()).unwrap();
    let t = Instant::now();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    let took = t.elapsed();
    assert!(
        matches!(&r.outcome, Outcome::Violation(v) if v.kind() == ViolationKind::Timeout),
        "{:?}",
        r.outcome
    );
    assert!(took < Duration::from_millis(1_000), "took {took:?}");
    assert_eq!(r.fuel_consumed, 0);
}

/// Fuel mode is unchanged: the same loop runs out of fuel.
#[test]
fn fuel_still_stops_a_loop() {
    let mut p = base();
    p.fuel = 10_000_000;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let r = sandbox
        .run(
            &sandbox.compile(LOOP.as_bytes()).unwrap(),
            "_start",
            b"",
            (),
        )
        .unwrap();
    assert!(
        matches!(&r.outcome, Outcome::Violation(v) if v.kind() == ViolationKind::FuelExhausted),
        "{:?}",
        r.outcome
    );
}

/// Epoch mode with a pool computes the same result as the default.
#[test]
fn epoch_gives_the_same_result() {
    let dir = tempfile::tempdir().unwrap();
    let plain: Sandbox = Sandbox::new(wasi(dir.path(), base())).unwrap();
    let fast: Sandbox = Sandbox::new(wasi(dir.path(), epoch(pooled(base())))).unwrap();
    let a = plain
        .run(
            &plain.compile(COMPUTE.as_bytes()).unwrap(),
            "_start",
            b"",
            (),
        )
        .unwrap();
    let b = fast
        .run(
            &fast.compile(COMPUTE.as_bytes()).unwrap(),
            "_start",
            b"",
            (),
        )
        .unwrap();
    assert_eq!(format!("{:?}", a.outcome), format!("{:?}", b.outcome));
}
