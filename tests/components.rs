//! WASI 0.2 components under hostbound. Fixtures: tests/fixtures/components,
//! built from tests/component-guests (see build.ps1 / build.sh there).

#![allow(clippy::field_reassign_with_default)]

use std::time::Duration;

use hostbound::{Error, Outcome, Policy, Sandbox, ViolationKind};

fn fixture(name: &str) -> Vec<u8> {
    let p = format!(
        "{}/tests/fixtures/components/{name}.wasm",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn policy() -> Policy {
    let mut p = Policy::default();
    p.timeout_ms = 2_000;
    p.enable_wasi().args = vec!["echo".into(), "a".into()];
    p
}

fn violation(o: &Outcome) -> Option<ViolationKind> {
    match o {
        Outcome::Violation(v) => Some(v.kind()),
        _ => None,
    }
}

#[test]
fn stdio_args_and_exit_code() {
    let sandbox: Sandbox = Sandbox::new(policy()).unwrap();
    let c = sandbox.compile_component(&fixture("echo")).unwrap();
    let r = sandbox.run_component(&c, b"hello", ()).unwrap();
    assert!(matches!(r.outcome, Outcome::Exited(3)), "{:?}", r.outcome);
    assert_eq!(r.stdout, b"HELLO");
    assert_eq!(String::from_utf8_lossy(&r.stderr), "echo a");
}

#[test]
fn fuel_stops_a_spinning_component() {
    let mut p = policy();
    p.fuel = 5_000_000;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let c = sandbox.compile_component(&fixture("spin")).unwrap();
    let r = sandbox.run_component(&c, b"", ()).unwrap();
    assert_eq!(
        violation(&r.outcome),
        Some(ViolationKind::FuelExhausted),
        "{:?}",
        r.outcome
    );
}

#[test]
fn timeout_stops_a_sleeping_component() {
    let mut p = policy();
    p.timeout_ms = 300;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let c = sandbox.compile_component(&fixture("sleep")).unwrap();
    let r = sandbox.run_component(&c, b"", ()).unwrap();
    assert_eq!(
        violation(&r.outcome),
        Some(ViolationKind::Timeout),
        "{:?}",
        r.outcome
    );
    assert!(r.elapsed < Duration::from_millis(1_500), "{:?}", r.elapsed);
    assert!(r.stdout.is_empty());
}

#[test]
fn memory_budget_stops_a_growing_component() {
    let mut p = policy();
    p.memory_budget_bytes = 32 << 20;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let c = sandbox.compile_component(&fixture("grow")).unwrap();
    let r = sandbox.run_component(&c, b"", ()).unwrap();
    assert_eq!(
        violation(&r.outcome),
        Some(ViolationKind::MemoryBudget),
        "{:?}",
        r.outcome
    );
    assert!(r.peak_budget_bytes <= 32 << 20);
}

#[test]
fn files_outside_preopens_are_refused() {
    let sandbox: Sandbox = Sandbox::new(policy()).unwrap();
    let c = sandbox.compile_component(&fixture("files")).unwrap();
    let r = sandbox.run_component(&c, b"", ()).unwrap();
    assert!(
        matches!(r.outcome, Outcome::Exited(0)),
        "{:?} {}",
        r.outcome,
        String::from_utf8_lossy(&r.stdout)
    );
}

#[test]
fn components_need_wasi() {
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let err = sandbox.compile_component(&fixture("echo")).err().unwrap();
    assert_eq!(
        err.violation_kind(),
        Some(ViolationKind::ImportDenied),
        "{err}"
    );
}

#[test]
fn sockets_are_refused_without_a_network_grant() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut p = policy();
    p.enable_wasi().args = vec!["net".into(), format!("127.0.0.1:{port}")];
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    // Linking succeeds (toolchains import all of wasi:sockets); using it does not.
    let c = sandbox.compile_component(&fixture("net")).unwrap();
    let r = sandbox.run_component(&c, b"", ()).unwrap();
    let out = String::from_utf8_lossy(&r.stdout);
    assert!(out.starts_with("refused"), "{out}");
    drop(listener);
}

#[test]
fn network_grants_are_enforced_per_address() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming().take(1) {
            drop(s);
        }
    });

    let run = |grant: &str, target: String| {
        let mut p = policy();
        let w = p.enable_wasi();
        w.network = vec![grant.into()];
        w.args = vec!["net".into(), target];
        let sandbox: Sandbox = Sandbox::new(p).unwrap();
        let c = sandbox.compile_component(&fixture("net")).unwrap();
        let r = sandbox.run_component(&c, b"", ()).unwrap();
        String::from_utf8_lossy(&r.stdout).trim().to_owned()
    };
    let allowed = run(&format!("127.0.0.1:{port}"), format!("127.0.0.1:{port}"));
    assert_eq!(allowed, "connected");
    let other_port = port.wrapping_add(1).max(1);
    let denied = run(
        &format!("127.0.0.1:{port}"),
        format!("127.0.0.1:{other_port}"),
    );
    assert!(denied.starts_with("refused"), "{denied}");
}

#[test]
fn network_guard_logs_and_limits_socket_uses() {
    use std::sync::Arc;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming().take(2) {
            drop(s);
        }
    });
    let mut p = policy();
    let w = p.enable_wasi();
    w.network = vec![format!("127.0.0.1:{port}")];
    w.args = vec!["net".into(), format!("127.0.0.1:{port}")];
    let mut sandbox: Sandbox = Sandbox::new(p).unwrap();
    let guard = Arc::new(hostbound::NetworkGuard::new().max_uses(1));
    let g = guard.clone();
    sandbox.on_network(move |e| g.check(e));
    let c = sandbox.compile_component(&fixture("net")).unwrap();
    let run = || {
        let r = sandbox.run_component(&c, b"", ()).unwrap();
        String::from_utf8_lossy(&r.stdout).trim().to_owned()
    };
    assert_eq!(run(), "connected");
    let second = run();
    assert!(second.starts_with("refused"), "{second}");
    let connects: Vec<_> = guard
        .events()
        .into_iter()
        .filter(|e| e.kind == hostbound::NetworkUse::TcpConnect)
        .collect();
    assert_eq!(connects.len(), 2, "{:?}", guard.events());
    assert!(connects[0].granted);
    assert!(!connects[1].granted);
    assert_eq!(connects[0].addr.port(), port);
}

#[test]
fn bad_network_grant_is_a_policy_error() {
    let mut p = policy();
    p.enable_wasi().network = vec!["localhost".into()];
    assert!(matches!(Sandbox::<()>::new(p), Err(Error::Policy(_))));
}
