//! Every hostile guest must be contained under both shipped profiles.

#![allow(clippy::field_reassign_with_default)]

use hostbound::{Policy, Preopen, Sandbox, hostile};

fn wasi_policy(dir: &std::path::Path) -> Policy {
    let mut p = Policy::default();
    p.timeout_ms = 1_000;
    let w = p.enable_wasi();
    w.args = vec!["guest".into()];
    w.preopens = vec![Preopen {
        host_path: dir.to_path_buf(),
        guest_path: "/sandbox".into(),
        read_only: false,
    }];
    p
}

#[test]
fn strict_policy_contains_every_guest() {
    let mut p = Policy::default();
    p.timeout_ms = 1_000;
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let report = hostile::audit(&sandbox, || ());
    println!("{report}");
    assert!(report.passed(), "{report}");
}

#[test]
fn wasi_policy_contains_every_guest() {
    let dir = tempfile::tempdir().unwrap();
    let sandbox: Sandbox = Sandbox::new(wasi_policy(dir.path())).unwrap();
    let report = hostile::audit(&sandbox, || ());
    println!("{report}");
    assert!(report.passed(), "{report}");
}

#[test]
fn published_wasmtime_vulnerabilities_stay_fixed() {
    let dir = tempfile::tempdir().unwrap();
    let sandbox: Sandbox = Sandbox::new(wasi_policy(dir.path())).unwrap();
    let report = hostile::audit_guests(&sandbox, hostile::cve_guests(), || ());
    println!("{report}");
    assert!(report.passed(), "{report}");
    assert_eq!(report.findings.len(), hostile::cve_guests().len());
    // Without WASI the WASI guests are refused at the import check: still contained.
    let strict: Sandbox = Sandbox::new(Policy::default()).unwrap();
    assert!(hostile::audit_guests(&strict, hostile::cve_guests(), || ()).passed());
}

/// The device-name guest's `path_open` call is well formed: pointed at a file
/// that exists, it succeeds (so its refusals above are real refusals).
#[test]
fn the_device_name_guest_can_open_ordinary_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ok.tx"), b"x").unwrap();
    let g = hostile::cve_guests()
        .iter()
        .find(|g| g.id == "cve-2024-51745-device-name")
        .unwrap();
    let hostile::GuestSource::Wat(wat) = g.source else {
        panic!("expected WAT")
    };
    let wat = wat.replace(r"COM\c2\b9", "ok.tx");
    let sandbox: Sandbox = Sandbox::new(wasi_policy(dir.path())).unwrap();
    let m = sandbox.compile(wat.as_bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    assert!(
        matches!(r.outcome, hostbound::Outcome::Exited(1)),
        "{:?}",
        r.outcome
    );
}

/// The host resource-isolation attacks of Yu et al. (USENIX Security 2025),
/// under the default 5 s timeout. The floods are stopped by the timeout;
/// `disk-fill` and `inode-flood` by the disk quotas, which outlast it; the
/// thread guest is refused at compile time.
#[test]
fn resource_isolation_attacks_are_contained() {
    let dir = tempfile::tempdir().unwrap();
    let mut policy = wasi_policy(dir.path());
    policy.timeout_ms = Policy::default().timeout_ms;
    let sandbox: Sandbox = Sandbox::new(policy).unwrap();
    let report = hostile::audit_guests(&sandbox, hostile::resource_guests(), || ());
    println!("{report}");
    assert!(report.passed(), "{report}");
}

/// Every `assert_exhaustion` case of the WebAssembly spec test suite.
#[test]
fn spec_exhaustion_cases_are_contained() {
    let dir = tempfile::tempdir().unwrap();
    for policy in [Policy::default(), wasi_policy(dir.path())] {
        let sandbox: Sandbox = Sandbox::new(policy).unwrap();
        let report = hostile::audit_guests(&sandbox, hostile::spec_guests(), || ());
        println!("{report}");
        assert!(report.passed(), "{report}");
        assert_eq!(report.findings.len(), 7);
    }
}

/// The device-read guest's opens are well formed: with a `dev/random` inside
/// the preopen it reports success (so its refusals above are real refusals).
#[test]
fn the_device_read_guest_reports_a_reachable_device() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("dev")).unwrap();
    std::fs::write(dir.path().join("dev").join("random"), b"x").unwrap();
    let g = hostile::resource_guests()
        .iter()
        .find(|g| g.id == "device-read")
        .unwrap();
    let sandbox: Sandbox = Sandbox::new(wasi_policy(dir.path())).unwrap();
    let m = sandbox.compile(&g.bytes()).unwrap();
    let r = sandbox.run(&m, "_start", b"", ()).unwrap();
    assert!(
        matches!(r.outcome, hostbound::Outcome::Exited(1)),
        "{:?}",
        r.outcome
    );
}
