//! `Policy::host_call_fuel`: fuel for time spent inside host calls.
//!
//! Fuel counts guest instructions, so a loop of cheap host calls can run far
//! longer per unit of fuel than guest code (`examples/host_call_fuel.rs`
//! measures it). With `host_call_fuel` set, every host call and every
//! `poll_oneoff` subscription is charged, so fuel bounds host work too.

#![allow(clippy::field_reassign_with_default)]

use hostbound::{CpuLimit, Outcome, Policy, Sandbox, ViolationKind};

/// Calls `clock_time_get` `calls` times, then returns.
fn clock_calls(calls: u32) -> String {
    format!(
        r#"(module
             (import "wasi_snapshot_preview1" "clock_time_get"
               (func $now (param i32 i64 i32) (result i32)))
             (memory (export "memory") 1)
             (func (export "_start") (local $i i32)
               (loop $l
                 (drop (call $now (i32.const 1) (i64.const 1) (i32.const 64)))
                 (local.set $i (i32.add (local.get $i) (i32.const 1)))
                 (br_if $l (i32.lt_u (local.get $i) (i32.const {calls}))))))"#
    )
}

/// One `poll_oneoff` with `subs` relative clock subscriptions of timeout 0.
fn one_poll(subs: u32) -> String {
    format!(
        r#"(module
             (import "wasi_snapshot_preview1" "poll_oneoff"
               (func $poll (param i32 i32 i32 i32) (result i32)))
             (memory (export "memory") 1)
             (func (export "_start") (local $i i32)
               (loop $fill
                 (i32.store (i32.add (i32.mul (local.get $i) (i32.const 48)) (i32.const 16))
                   (i32.const 1))
                 (local.set $i (i32.add (local.get $i) (i32.const 1)))
                 (br_if $fill (i32.lt_u (local.get $i) (i32.const {subs}))))
               (drop (call $poll (i32.const 0) (i32.const 32768) (i32.const {subs})
                 (i32.const 60000)))))"#
    )
}

/// Polls 128 subscriptions forever: the CVE-2026-115380 shape.
const POLL_FLOOD: &str = r#"(module
  (import "wasi_snapshot_preview1" "poll_oneoff"
    (func $poll (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "_start") (local $i i32)
    (loop $fill
      (i32.store (i32.add (i32.mul (local.get $i) (i32.const 48)) (i32.const 16)) (i32.const 1))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $fill (i32.lt_u (local.get $i) (i32.const 128))))
    (loop $flood
      (drop (call $poll (i32.const 0) (i32.const 8192) (i32.const 128) (i32.const 16384)))
      (br $flood))))"#;

fn policy(host_call_fuel: u64) -> Policy {
    let mut p = Policy::default();
    p.host_call_fuel = host_call_fuel;
    p.enable_wasi();
    p
}

fn run(p: Policy, wat: &str) -> hostbound::RunReport<()> {
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let m = sandbox.compile(wat.as_bytes()).unwrap();
    sandbox.run(&m, "_start", b"", ()).unwrap()
}

#[test]
fn each_host_call_is_charged() {
    let base = run(policy(0), &clock_calls(1_000));
    let charged = run(policy(5_000), &clock_calls(1_000));
    assert!(
        matches!(base.outcome, Outcome::Exited(0)),
        "{:?}",
        base.outcome
    );
    assert!(
        matches!(charged.outcome, Outcome::Exited(0)),
        "{:?}",
        charged.outcome
    );
    // Fuel is deterministic: the difference is exactly the calls' charge.
    assert_eq!(charged.fuel_consumed - base.fuel_consumed, 1_000 * 5_000);
}

#[test]
fn each_poll_subscription_is_charged() {
    let base = run(policy(0), &one_poll(64));
    let charged = run(policy(1_000), &one_poll(64));
    assert!(
        matches!(charged.outcome, Outcome::Exited(0)),
        "{:?}",
        charged.outcome
    );
    // One call plus 64 subscriptions.
    assert_eq!(charged.fuel_consumed - base.fuel_consumed, 65 * 1_000);
}

/// Without the charge only the timeout stops a host-call flood; with it, fuel
/// does, long before the timeout.
#[test]
fn fuel_stops_a_host_call_flood() {
    let mut p = policy(3_000);
    p.fuel = 20_000_000;
    p.timeout_ms = 30_000;
    let r = run(p, POLL_FLOOD);
    let Outcome::Violation(v) = &r.outcome else {
        panic!("{:?}", r.outcome)
    };
    assert_eq!(v.kind(), ViolationKind::FuelExhausted);
    assert_eq!(r.fuel_consumed, 20_000_000);
    assert!(r.elapsed.as_secs() < 15, "{:?}", r.elapsed);
}

#[test]
fn component_host_calls_are_charged() {
    let bytes = include_bytes!("fixtures/components/echo.wasm");
    let mut p = policy(0);
    p.enable_wasi().args = vec!["echo".into()];
    let base = {
        let sandbox: Sandbox = Sandbox::new(p.clone()).unwrap();
        let c = sandbox.compile_component(bytes).unwrap();
        sandbox.run_component(&c, b"hi", ()).unwrap()
    };
    assert!(
        matches!(base.outcome, Outcome::Exited(3)),
        "{:?}",
        base.outcome
    );
    // Charging more per call than the whole run's fuel stops it at the first
    // host call.
    p.host_call_fuel = p.fuel;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let c = sandbox.compile_component(bytes).unwrap();
    let r = sandbox.run_component(&c, b"hi", ()).unwrap();
    let Outcome::Violation(v) = &r.outcome else {
        panic!("{:?}", r.outcome)
    };
    assert_eq!(v.kind(), ViolationKind::FuelExhausted);
}

#[test]
fn epoch_mode_refuses_host_call_fuel() {
    let mut p = policy(1);
    p.cpu_limit = CpuLimit::Epoch;
    let Err(err) = Sandbox::<()>::new(p) else {
        panic!("epoch mode accepted host_call_fuel")
    };
    let err = err.to_string();
    assert!(err.contains("host_call_fuel"), "{err}");
}
