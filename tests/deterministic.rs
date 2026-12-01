//! `Policy::deterministic_seed`: same seed, same output; different seed or no
//! seed, different output.

use hostbound::{Outcome, Policy, Sandbox};

/// Prints 16 random bytes followed by the 8-byte wall-clock time.
const GUEST: &str = r#"(module
  (import "wasi_snapshot_preview1" "random_get" (func $rand (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "_start")
    (drop (call $rand (i32.const 64) (i32.const 16)))
    (drop (call $clock (i32.const 0) (i64.const 0) (i32.const 80)))
    (i32.store (i32.const 0) (i32.const 64))
    (i32.store (i32.const 4) (i32.const 24))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;

fn output(seed: Option<u64>) -> Vec<u8> {
    let mut p = Policy {
        deterministic_seed: seed,
        ..Policy::default()
    };
    p.enable_wasi();
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox.compile(GUEST.as_bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
    assert_eq!(r.stdout.len(), 24);
    r.stdout
}

#[test]
fn same_seed_same_output_across_sandboxes() {
    let a = output(Some(42));
    let b = output(Some(42));
    assert_eq!(a, b);
    // The clock reads 2000-01-01T00:00:00Z plus one 1 µs tick, in nanoseconds.
    let nanos = u64::from_le_bytes(a[16..24].try_into().unwrap());
    assert_eq!(nanos, 946_684_800 * 1_000_000_000 + 1_000);
}

#[test]
fn different_seed_or_no_seed_differs() {
    assert_ne!(output(Some(1))[..16], output(Some(2))[..16]);
    assert_ne!(output(None), output(None));
}

#[test]
fn hostile_suite_still_contained_in_deterministic_mode() {
    let mut p = Policy {
        deterministic_seed: Some(7),
        timeout_ms: 1_000,
        ..Policy::default()
    };
    p.enable_wasi();
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let report = hostbound::hostile::audit(&sandbox, || ());
    assert!(report.passed(), "{report}");
}
