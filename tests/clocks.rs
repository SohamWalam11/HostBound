//! `Policy::clock_resolution_ns`: what timer a guest can build.

use hostbound::{Outcome, Policy, Sandbox};

/// Reads clock `$id` 200,000 times. Writes two little-endian u64s to stdout:
/// the smallest nonzero step seen, and 1 if every reading was a multiple of
/// the u64 at offset 64 (the expected resolution), else 0.
fn probe(clock_id: u32, res: u64) -> String {
    format!(
        r#"(module
  (import "wasi_snapshot_preview1" "clock_time_get" (func $now (param i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "_start") (local $i i32) (local $prev i64) (local $t i64) (local $min i64) (local $ok i64)
    (i64.store (i32.const 64) (i64.const {res}))
    (local.set $min (i64.const -1))
    (local.set $ok (i64.const 1))
    (drop (call $now (i32.const {clock_id}) (i64.const 1) (i32.const 0)))
    (local.set $prev (i64.load (i32.const 0)))
    (loop $l
      (drop (call $now (i32.const {clock_id}) (i64.const 1) (i32.const 0)))
      (local.set $t (i64.load (i32.const 0)))
      (if (i64.ne (i64.rem_u (local.get $t) (i64.load (i32.const 64))) (i64.const 0))
        (then (local.set $ok (i64.const 0))))
      (if (i32.and (i64.ne (local.get $t) (local.get $prev))
                   (i64.lt_u (i64.sub (local.get $t) (local.get $prev)) (local.get $min)))
        (then (local.set $min (i64.sub (local.get $t) (local.get $prev)))))
      (local.set $prev (local.get $t))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 200000))))
    (i64.store (i32.const 16) (local.get $min))
    (i64.store (i32.const 24) (local.get $ok))
    (i32.store (i32.const 32) (i32.const 16))
    (i32.store (i32.const 36) (i32.const 16))
    (drop (call $write (i32.const 1) (i32.const 32) (i32.const 1) (i32.const 40)))))"#
    )
}

fn run(policy: Policy, clock_id: u32, res: u64) -> (u64, bool) {
    let sb: Sandbox = Sandbox::new(policy).unwrap();
    let m = sb.compile(probe(clock_id, res).as_bytes()).unwrap();
    let r = sb.run(&m, "_start", b"", ()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
    let min = u64::from_le_bytes(r.stdout[0..8].try_into().unwrap());
    let ok = u64::from_le_bytes(r.stdout[8..16].try_into().unwrap()) == 1;
    (min, ok)
}

fn wasi(clock: Option<u64>) -> Policy {
    let mut p = Policy {
        clock_resolution_ns: clock,
        fuel: 5_000_000_000,
        timeout_ms: 30_000,
        ..Policy::default()
    };
    p.enable_wasi();
    p
}

#[test]
fn the_default_policy_hides_fine_timing() {
    assert_eq!(Policy::default().clock_resolution_ns, Some(100_000));
    for clock in [0, 1] {
        let (min, multiples) = run(wasi(Some(100_000)), clock, 100_000);
        assert!(
            multiples,
            "clock {clock}: a reading was not a multiple of 100 µs"
        );
        // u64::MAX means the clock never ticked during the loop: also fine.
        assert!(min >= 100_000, "clock {clock}: saw a {min} ns step");
    }
}

#[test]
fn full_precision_is_available_when_asked_for() {
    let (min, _) = run(wasi(None), 1, 1);
    assert!(
        min < 100_000,
        "the host monotonic clock should step finer than 100 µs, saw {min} ns"
    );
}

#[test]
fn zero_resolution_is_rejected() {
    let err = Sandbox::<()>::new(wasi(Some(0))).err().unwrap();
    assert!(err.to_string().contains("clock_resolution_ns"), "{err}");
}

#[test]
fn timer_probe_reports_the_resolution() {
    let coarse: Sandbox = Sandbox::new(wasi(Some(100_000))).unwrap();
    let r = hostbound::hostile::timer_resolution(&coarse, ()).unwrap();
    assert!(r.is_none_or(|d| d.as_nanos() >= 100_000), "{r:?}");
    let fine: Sandbox = Sandbox::new(wasi(None)).unwrap();
    let r = hostbound::hostile::timer_resolution(&fine, ())
        .unwrap()
        .unwrap();
    assert!(r.as_nanos() < 100_000, "{r:?}");
    let no_wasi: Sandbox = Sandbox::new(Policy::default()).unwrap();
    assert_eq!(
        hostbound::hostile::timer_resolution(&no_wasi, ()).unwrap(),
        None
    );
}
