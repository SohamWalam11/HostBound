//! A budget shared by several sandboxes bounds their runs together.

use std::sync::{Arc, Barrier};

use hostbound::{Outcome, Policy, Sandbox, SandboxState, SharedBudget, ViolationKind};

/// Grows memory to 32 MiB (512 pages), waits, then exits 0.
const GUEST: &str = r#"(module
  (memory 1)
  (func (export "_start")
    (if (i32.eq (memory.grow (i32.const 511)) (i32.const -1)) (then unreachable))))"#;

#[test]
fn sandboxes_sharing_a_budget_cannot_take_more_than_it_together() {
    // Each policy allows 64 MiB; the shared budget allows 40 MiB in total.
    let shared = SharedBudget::new(40 * 1024 * 1024);
    let mut a: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let mut b: Sandbox = Sandbox::new(Policy::default()).unwrap();
    a.share_budget(shared.clone());
    b.share_budget(shared.clone());

    // One at a time both fit, and each run gives its bytes back.
    for s in [&a, &b] {
        let m = s.compile(GUEST.as_bytes()).unwrap();
        let r = s.run(&m, "_start", b"", ()).unwrap();
        assert!(matches!(r.outcome, Outcome::Exited(0)), "{:?}", r.outcome);
    }
    assert_eq!(shared.used(), 0);
    assert_eq!(shared.peak(), 32 * 1024 * 1024);

    // Hold 32 MiB of the shared budget the way a running guest would, from a
    // host function that charges it and waits.
    let barrier = Arc::new(Barrier::new(2));
    let mut holder: Sandbox<Arc<Barrier>> = Sandbox::new({
        let mut p = Policy::default();
        p.allowed_host_imports
            .insert(("host".into(), "hold".into()));
        p
    })
    .unwrap();
    holder.share_budget(shared.clone());
    holder
        .host_fn(
            "host",
            "hold",
            |mut c: wasmtime::Caller<'_, SandboxState<Arc<Barrier>>>| -> wasmtime::Result<()> {
                c.data_mut().charge(32 * 1024 * 1024)?;
                let b = c.data().data().clone();
                b.wait(); // the charge is in place
                b.wait(); // the other sandbox has run
                Ok(())
            },
        )
        .unwrap();
    let m = holder
        .compile(br#"(module (import "host" "hold" (func $h)) (func (export "_start") call $h))"#)
        .unwrap();
    let t = {
        let barrier = barrier.clone();
        std::thread::spawn(move || holder.run(&m, "_start", b"", barrier).unwrap().outcome)
    };
    barrier.wait();
    let m = a.compile(GUEST.as_bytes()).unwrap();
    let r = a.run(&m, "_start", b"", ()).unwrap();
    barrier.wait();
    assert!(
        matches!(&r.outcome, Outcome::Violation(v) if v.kind() == ViolationKind::SharedBudget),
        "{:?}",
        r.outcome
    );
    assert!(matches!(t.join().unwrap(), Outcome::Exited(0)));
    assert_eq!(shared.used(), 0, "every run returned what it held");
}
