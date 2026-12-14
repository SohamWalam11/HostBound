//! `Sandbox::new_pooled`: the pooling allocator changes how memory is
//! allocated, not what a guest may do.

#![allow(clippy::field_reassign_with_default)]

use std::time::Duration;

use hostbound::{Error, Outcome, Policy, Preopen, Sandbox, hostile};

#[test]
fn pooled_sandbox_contains_every_hostile_guest() {
    let dir = tempfile::tempdir().unwrap();
    let mut p = Policy::default();
    p.timeout_ms = 1_000;
    let w = p.enable_wasi();
    w.args = vec!["guest".into()];
    w.preopens = vec![Preopen {
        host_path: dir.path().to_path_buf(),
        guest_path: "/sandbox".into(),
        read_only: false,
    }];
    let sb: Sandbox = Sandbox::new_pooled(p, 2).unwrap();
    let report = hostile::audit(&sb, || ());
    println!("{report}");
    assert!(report.passed(), "{report}");
}

#[test]
fn reused_slots_start_zeroed() {
    // Writes a marker, then reports whether the marker was already there.
    let wat = r#"(module
      (memory (export "memory") 1)
      (func (export "_start")
        (if (i32.eq (i32.load (i32.const 4096)) (i32.const 0x5ec3e7))
          (then unreachable))
        (i32.store (i32.const 4096) (i32.const 0x5ec3e7))))"#;
    let sb: Sandbox = Sandbox::new_pooled(Policy::default(), 1).unwrap();
    let m = sb.compile(wat.as_bytes()).unwrap();
    for _ in 0..3 {
        let r = sb.run(&m, "_start", b"", ()).unwrap();
        assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
    }
}

#[test]
fn a_full_pool_is_a_setup_error_not_a_guest_failure() {
    let mut p = Policy::default();
    p.timeout_ms = 3_000;
    p.fuel = u64::MAX / 2;
    let sb: Sandbox = Sandbox::new_pooled(p, 1).unwrap();
    let spin = sb
        .compile(br#"(module (func (export "_start") (loop (br 0))))"#)
        .unwrap();
    let quick = sb.compile(br#"(module (func (export "_start")))"#).unwrap();
    std::thread::scope(|s| {
        let busy = s.spawn(|| sb.run(&spin, "_start", b"", ()).unwrap());
        std::thread::sleep(Duration::from_millis(500));
        let err = sb.run(&quick, "_start", b"", ()).unwrap_err();
        assert!(matches!(err, Error::Setup(_)), "{err}");
        busy.join().unwrap();
    });
    // Once the slot is free again, runs succeed.
    let r = sb.run(&quick, "_start", b"", ()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
    assert!(Sandbox::<()>::new_pooled(Policy::default(), 0).is_err());
}
