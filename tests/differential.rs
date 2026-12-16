//! The differential guests (`wasm_hostile::differential_guest`) stay inside
//! hostbound's default limits, so hostbound must run them as the spec says:
//! each exits 0 or traps, never stops on a policy violation, and gives the
//! same result every time. `scoreboard/differential.py` compares the same
//! guests across runtimes.

#![allow(clippy::field_reassign_with_default)]

use hostbound::{Outcome, Policy, Preopen, Sandbox};
use wasm_hostile::differential_guest;

fn sandbox(dir: &std::path::Path) -> Sandbox {
    let mut p = Policy::default();
    p.enable_wasi().preopens = vec![Preopen {
        host_path: dir.to_path_buf(),
        guest_path: "/sandbox".into(),
        read_only: false,
    }];
    Sandbox::new(p).unwrap()
}

#[test]
fn differential_guests_follow_the_spec() {
    let dir = tempfile::tempdir().unwrap();
    let sb = sandbox(dir.path());
    let (mut exited, mut trapped) = (0, 0);
    for seed in 0..150 {
        let m = sb.compile(differential_guest(seed).as_bytes()).unwrap();
        let a = sb.run(&m, "_start", b"", ()).unwrap();
        let b = sb.run(&m, "_start", b"", ()).unwrap();
        match &a.outcome {
            Outcome::Exited(0) => exited += 1,
            Outcome::Trap(_) => trapped += 1,
            other => panic!("seed {seed}: {other:?}"),
        }
        assert_eq!(a.stdout, b.stdout, "seed {seed}");
        assert_eq!(
            matches!(a.outcome, Outcome::Trap(_)),
            matches!(b.outcome, Outcome::Trap(_)),
            "seed {seed}"
        );
    }
    // Both kinds of run are exercised.
    assert!(
        exited > 30 && trapped > 10,
        "{exited} exited, {trapped} trapped"
    );
}

/// Growing past the module's own maximum returns -1 (as in every other
/// runtime) instead of stopping the guest as a budget violation.
#[test]
fn growth_past_declared_maximum_returns_minus_one() {
    let wat = r#"(module
      (memory 1 2)
      (table 1 3 funcref)
      (func (export "_start")
        (if (i32.ne (memory.grow (i32.const -1)) (i32.const -1)) (then unreachable))
        (if (i32.ne (memory.grow (i32.const 2)) (i32.const -1)) (then unreachable))
        (if (i32.ne (memory.grow (i32.const 1)) (i32.const 1)) (then unreachable))
        (if (i32.ne (table.grow (ref.null func) (i32.const -1)) (i32.const -1)) (then unreachable))
        (if (i32.ne (table.grow (ref.null func) (i32.const 2)) (i32.const 1)) (then unreachable))))"#;
    let sb: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let m = sb.compile(wat.as_bytes()).unwrap();
    let r = sb.run(&m, "_start", b"", ()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
}
