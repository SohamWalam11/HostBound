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
