//! `Policy::instance_pool`: the pooling allocator changes how memory is
//! allocated, not what a guest may do.

#![allow(clippy::field_reassign_with_default)]

use hostbound::{Outcome, Policy, Preopen, Sandbox, hostile};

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
    p.instance_pool = 2;
    let sb: Sandbox = Sandbox::new(p).unwrap();
    let report = hostile::audit(&sb, || ());
    println!("{report}");
    assert!(report.passed(), "{report}");
    // The pool's linker carries the disk quota too.
    let report = hostile::audit_guests(&sb, hostile::resource_guests(), || ());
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
    let mut p = Policy::default();
    p.instance_pool = 1;
    let sb: Sandbox = Sandbox::new(p).unwrap();
    let m = sb.compile(wat.as_bytes()).unwrap();
    for _ in 0..3 {
        let r = sb.run(&m, "_start", b"", ()).unwrap();
        assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
    }
}
