//! `Sandbox::compile_isolated`: this test binary is its own compile worker.

use std::time::Duration;

use hostbound::{Error, Outcome, Policy, Sandbox, ViolationKind};

fn main() {
    hostbound::compile_worker();

    let exe = std::env::current_exe().expect("test executable path");
    let sandbox: Sandbox = Sandbox::new(Policy::default()).expect("sandbox");

    // 1. A normal module compiles in the worker and runs in the parent.
    let wasm = wat::parse_str(r#"(module (func (export "_start") (loop (br 0))))"#).unwrap();
    let m = sandbox
        .compile_isolated(&wasm, &exe, Duration::from_secs(30))
        .expect("isolated compile");
    let r = sandbox.run(&m, "_start", b"", ()).expect("run");
    assert!(
        matches!(&r.outcome, Outcome::Violation(v) if v.kind() == ViolationKind::FuelExhausted),
        "{:?}",
        r.outcome
    );
    println!("ok: compiled in worker, ran in parent");

    // 1b. The worker's artifacts also load into a pooled sandbox.
    let pooled: Sandbox = Sandbox::new_pooled(Policy::default(), 2).expect("pooled sandbox");
    let m = pooled
        .compile_isolated(&wasm, &exe, Duration::from_secs(30))
        .expect("isolated compile for the pooled engine");
    let r = pooled.run(&m, "_start", b"", ()).expect("pooled run");
    assert!(
        matches!(&r.outcome, Outcome::Violation(v) if v.kind() == ViolationKind::FuelExhausted),
        "{:?}",
        r.outcome
    );
    println!("ok: worker artifacts run in a pooled sandbox");

    // 2. Import checks still apply to isolated compiles.
    let bad = wat::parse_str(r#"(module (import "env" "x" (func)))"#).unwrap();
    let err = sandbox
        .compile_isolated(&bad, &exe, Duration::from_secs(30))
        .err()
        .expect("import must be denied");
    assert_eq!(err.violation_kind(), Some(ViolationKind::ImportDenied));
    println!("ok: imports checked");

    // 3. Invalid bytes are reported as an invalid module, from the worker.
    let err = sandbox
        .compile_isolated(b"\0asm\x01\0\0\0\xff", &exe, Duration::from_secs(30))
        .err()
        .expect("invalid module");
    assert!(matches!(err, Error::InvalidModule(_)), "{err}");
    println!("ok: invalid module");

    // 4. A deadline the worker cannot meet kills it. The module has 20,000
    // functions so compiling it takes far longer than the deadline on any
    // machine; a tiny module can finish inside the parent's polling interval.
    let mut slow = String::from("(module");
    for i in 0..20_000 {
        slow.push_str(&format!(
            "(func (export \"f{i}\") (result i32) (i32.add (i32.const {i}) (i32.const 1)))"
        ));
    }
    slow.push(')');
    let slow = wat::parse_str(&slow).unwrap();
    let err = sandbox
        .compile_isolated(&slow, &exe, Duration::from_millis(20))
        .err()
        .expect("deadline must fire");
    assert_eq!(err.violation_kind(), Some(ViolationKind::CompileTimeout));
    println!("ok: compile timeout");

    // 5. A program that is not a worker is detected, not trusted.
    let not_worker = if cfg!(windows) { "cmd" } else { "true" };
    let err = sandbox
        .compile_isolated(
            &wasm,
            std::path::Path::new(not_worker),
            Duration::from_secs(30),
        )
        .err()
        .expect("non-worker must be rejected");
    assert!(
        matches!(err, Error::Setup(_) | Error::InvalidModule(_)),
        "{err}"
    );
    println!("ok: non-worker rejected");

    // 6. A reusable worker compiles several modules, survives an invalid
    // module, and is replaced after a missed deadline.
    let pool = hostbound::CompileWorker::new(&exe, 100);
    for _ in 0..3 {
        let m = sandbox
            .compile_isolated_with(&wasm, &pool, Duration::from_secs(30))
            .expect("reused worker compile");
        assert!(matches!(
            sandbox.run(&m, "_start", b"", ()).expect("run").outcome,
            Outcome::Violation(_)
        ));
    }
    let err = sandbox
        .compile_isolated_with(b"\0asm\x01\0\0\0\xff", &pool, Duration::from_secs(30))
        .err()
        .expect("invalid module");
    assert!(matches!(err, Error::InvalidModule(_)), "{err}");
    sandbox
        .compile_isolated_with(&wasm, &pool, Duration::from_secs(30))
        .expect("worker still serves after an invalid module");
    let err = sandbox
        .compile_isolated_with(&slow, &pool, Duration::from_millis(20))
        .err()
        .expect("deadline must fire");
    assert_eq!(err.violation_kind(), Some(ViolationKind::CompileTimeout));
    sandbox
        .compile_isolated_with(&wasm, &pool, Duration::from_secs(30))
        .expect("a new worker replaces the killed one");
    let not_worker = hostbound::CompileWorker::new(not_worker, 10);
    assert!(
        sandbox
            .compile_isolated_with(&wasm, &not_worker, Duration::from_secs(30))
            .is_err()
    );
    println!("ok: reusable worker");
    println!("isolated: 6 passed");
}
