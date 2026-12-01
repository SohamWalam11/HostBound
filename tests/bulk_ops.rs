//! wasmtime#14047: a bulk operation (`memory.fill`, `memory.copy`) is not
//! interrupted partway; fuel and epochs are checked once, after it completes
//! (wasmtime#14213). These tests pin down what that means under hostbound's
//! limits:
//!
//! - fuel is charged for it at one unit per byte by default, so fuel still
//!   bounds total bulk work;
//! - one operation cannot be interrupted, so the timeout can overshoot by up
//!   to one operation; the memory budget bounds the size of that operation.

#![allow(clippy::field_reassign_with_default)]

use std::time::Duration;

use hostbound::{Outcome, Policy, Sandbox, ViolationKind};

/// 900 pages = 56.25 MiB, under the 64 MiB default budget.
const PAGES: u32 = 900;
const BYTES: u64 = PAGES as u64 * 65536;

/// Fills all of memory with one `memory.fill`, `iters` times.
fn filler(iters: u32) -> String {
    format!(
        r#"(module (memory {PAGES})
             (func (export "_start") (local $i i32)
               (loop $l
                 (memory.fill (i32.const 0) (i32.const 7) (i32.const {BYTES}))
                 (local.set $i (i32.add (local.get $i) (i32.const 1)))
                 (br_if $l (i32.lt_u (local.get $i) (i32.const {iters}))))))"#
    )
}

fn violation(outcome: &Outcome) -> Option<ViolationKind> {
    match outcome {
        Outcome::Violation(v) => Some(v.kind()),
        _ => None,
    }
}

#[test]
fn bulk_fill_is_charged_about_one_fuel_per_byte() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let m = sandbox.compile(filler(1).as_bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
    println!(
        "one {BYTES}-byte memory.fill: {} fuel, {:?}",
        r.fuel_consumed, r.elapsed
    );
    assert!(r.fuel_consumed >= BYTES, "{}", r.fuel_consumed);
}

#[test]
fn fuel_bounds_total_bulk_work() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let m = sandbox.compile(filler(u32::MAX).as_bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    println!(
        "fill loop, default fuel: {:?} after {:?}",
        r.outcome, r.elapsed
    );
    assert_eq!(violation(&r.outcome), Some(ViolationKind::FuelExhausted));
}

#[test]
fn timeout_overshoot_is_at_most_one_bulk_operation() {
    let mut p = Policy::default();
    p.fuel = u64::MAX; // only the timeout can stop it
    p.timeout_ms = 300;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox.compile(filler(u32::MAX).as_bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    println!(
        "fill loop, no fuel limit: {:?} after {:?}",
        r.outcome, r.elapsed
    );
    assert_eq!(violation(&r.outcome), Some(ViolationKind::Timeout));
    // One 56 MiB fill takes milliseconds; allow generous CI slack.
    assert!(
        r.elapsed < Duration::from_millis(300 + 250),
        "{:?}",
        r.elapsed
    );
}
