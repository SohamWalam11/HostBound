//! Guest-to-host boundary: `Tainted`, `read_guest*`, `write_guest_bytes`, and
//! `Sandbox::fuzz_host_fns`.

use hostbound::hostfuzz::HostFuzzIssue;
use hostbound::wasmtime::Caller;
use hostbound::{
    Outcome, Policy, Sandbox, SandboxState, Tainted, read_guest, read_guest_str, write_guest_bytes,
};

fn policy() -> Policy {
    let mut p = Policy {
        timeout_ms: 300,
        ..Policy::default()
    };
    p.allow_host_import("host", "f");
    p
}

/// A guest that calls `host::f(ptr, len)` once and exits.
fn caller_guest(ptr: i64, len: i64) -> String {
    format!(
        r#"(module
             (import "host" "f" (func $f (param i32 i32)))
             (memory (export "memory") 1)
             (data (i32.const 0) "hi\ff")
             (func (export "_start") (call $f (i32.const {ptr}) (i32.const {len}))))"#
    )
}

fn run_with<F>(ptr: i64, len: i64, f: F) -> Outcome
where
    F: Fn(Caller<'_, SandboxState<()>>, u32, u32) -> hostbound::wasmtime::Result<()>
        + Send
        + Sync
        + 'static,
{
    let mut sb: Sandbox = Sandbox::new(policy()).unwrap();
    sb.host_fn("host", "f", f).unwrap();
    let m = sb.compile(caller_guest(ptr, len).as_bytes()).unwrap();
    sb.run(&m, "_start", b"", ()).unwrap().outcome
}

#[test]
fn read_guest_copies_once_and_stays_tainted() {
    let out = run_with(0, 2, |mut c, p, l| {
        let bytes = read_guest(&mut c, p, l)?;
        let text = bytes.verify(|b| {
            if b == b"hi" {
                Ok(b)
            } else {
                Err(hostbound::wasmtime::Error::msg("unexpected"))
            }
        })?;
        assert_eq!(text, b"hi");
        Ok(())
    });
    assert!(matches!(out, Outcome::Exited(0)), "{out:?}");
}

#[test]
fn read_guest_refuses_ranges_that_overflow_or_leave_memory() {
    for (ptr, len) in [(-1, 2), (65_535, 2), (-16, 32)] {
        let out = run_with(ptr, len, |mut c, p, l| read_guest(&mut c, p, l).map(drop));
        assert!(
            matches!(&out, Outcome::Trap(m) if m.contains("out of bounds")),
            "{ptr} {len}: {out:?}"
        );
    }
}

#[test]
fn read_guest_str_rejects_invalid_utf8() {
    let out = run_with(0, 3, |mut c, p, l| read_guest_str(&mut c, p, l).map(drop));
    assert!(
        matches!(&out, Outcome::Trap(m) if m.contains("not UTF-8")),
        "{out:?}"
    );
    let ok = run_with(0, 2, |mut c, p, l| {
        let s = read_guest_str(&mut c, p, l)?.into_unverified(); // only compared
        assert_eq!(s, "hi");
        Ok(())
    });
    assert!(matches!(ok, Outcome::Exited(0)));
}

#[test]
fn write_guest_bytes_checks_bounds_and_writes_nothing_on_failure() {
    let out = run_with(65_534, 0, |mut c, p, _| {
        write_guest_bytes(&mut c, p, b"abcd")
    });
    assert!(
        matches!(&out, Outcome::Trap(m) if m.contains("out of bounds")),
        "{out:?}"
    );
    let out = run_with(8, 0, |mut c, p, _| {
        write_guest_bytes(&mut c, p, b"abcd")?;
        let back = read_guest(&mut c, p, 4)?.into_unverified(); // only compared
        assert_eq!(back, b"abcd");
        Ok(())
    });
    assert!(matches!(out, Outcome::Exited(0)), "{out:?}");
}

#[test]
fn fuzzing_finds_a_host_function_that_trusts_an_index() {
    let mut sb: Sandbox<Vec<u8>> = Sandbox::new(policy()).unwrap();
    sb.host_fn(
        "host",
        "f",
        |c: Caller<'_, SandboxState<Vec<u8>>>, i: u32| {
            // Careless: indexes with a guest value.
            c.data().data()[i as usize] as i32
        },
    )
    .unwrap();
    let report = sb.fuzz_host_fns(20, 1, || vec![0; 16]).unwrap();
    assert!(!report.passed(), "{report}");
    let f = &report.findings[0];
    assert_eq!((f.module.as_str(), f.name.as_str()), ("host", "f"));
    assert!(
        matches!(&f.issue, HostFuzzIssue::Panic(m) if m.contains("index out of bounds")),
        "{report}"
    );
    assert!(report.to_string().contains("FAIL host::f"));
}

#[test]
fn fuzzing_passes_a_host_function_that_verifies_its_arguments() {
    let mut sb: Sandbox<Vec<u8>> = Sandbox::new(policy()).unwrap();
    sb.host_fn(
        "host",
        "f",
        |mut c: Caller<'_, SandboxState<Vec<u8>>>, ptr: u32, len: u32, i: u32| {
            let n = c.data().data().len() as u32;
            let i = Tainted::new(i).below(n)? as usize;
            let bytes = read_guest(&mut c, ptr, len)?.into_unverified(); // any bytes are fine here
            Ok(c.data().data()[i] as i64 + bytes.len() as i64)
        },
    )
    .unwrap();
    let report = sb.fuzz_host_fns(40, 7, || vec![0; 16]).unwrap();
    assert!(report.passed(), "{report}");
    assert_eq!(report.cases, 40);
    assert_eq!(report.fuzzed, vec![("host".to_owned(), "f".to_owned())]);
}

#[test]
fn fuzzing_reports_a_blocking_host_function_and_skips_ungranted_ones() {
    let mut sb: Sandbox = Sandbox::new(policy()).unwrap();
    sb.host_fn("host", "f", || {
        std::thread::sleep(std::time::Duration::from_millis(700))
    })
    .unwrap();
    sb.host_fn("host", "ungranted", |_: i32| {}).unwrap();
    let report = sb.fuzz_host_fns(1, 0, || ()).unwrap();
    assert!(
        matches!(report.findings[0].issue, HostFuzzIssue::Overran { .. }),
        "{report}"
    );
    assert_eq!(
        report.skipped,
        vec![(
            "host".into(),
            "ungranted".into(),
            "not granted by the policy"
        )]
    );
}

#[test]
fn fuzzing_is_reproducible_from_the_seed() {
    let make = || {
        let mut sb: Sandbox = Sandbox::new(policy()).unwrap();
        sb.host_fn("host", "f", |x: i64, y: f64| {
            assert!(x != i64::MIN || !y.is_nan(), "bad pair");
        })
        .unwrap();
        sb
    };
    let a = make().fuzz_host_fns(200, 42, || ()).unwrap();
    let b = make().fuzz_host_fns(200, 42, || ()).unwrap();
    assert_eq!(a.cases, b.cases);
    assert_eq!(
        a.findings
            .iter()
            .map(|f| f.calls.clone())
            .collect::<Vec<_>>(),
        b.findings
            .iter()
            .map(|f| f.calls.clone())
            .collect::<Vec<_>>()
    );
}
