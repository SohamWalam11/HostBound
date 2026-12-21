//! The hostile-guest audit ([`wasm_hostile`]), plus an adapter for [`Sandbox`].
//!
//! Everything in [`wasm_hostile`] is re-exported here. [`audit`] runs the
//! suite through a `hostbound` sandbox, and [`observe`] converts a
//! `hostbound` result for use with [`audit_with`] in your own harness.

pub use wasm_hostile::*;

use std::time::Duration;

use crate::error::{Error, ViolationKind};
use crate::sandbox::{Outcome, RunReport, Sandbox};

/// Runs the suite through `sandbox`, calling `data` for each run's state.
///
/// The time allowed per guest is the policy timeout plus one second.
pub fn audit<T: Send + 'static>(sandbox: &Sandbox<T>, data: impl FnMut() -> T) -> AuditReport {
    audit_guests(sandbox, guests(), data)
}

/// Runs any list of guests through `sandbox`, such as [`cve_guests`] or
/// [`resource_guests`]. Give the policy a preopened directory (a scratch
/// one) for those two: their WASI guests attack through fd 3.
///
/// The time allowed per guest is the policy timeout plus one second.
pub fn audit_guests<T: Send + 'static>(
    sandbox: &Sandbox<T>,
    suite: &[HostileGuest],
    mut data: impl FnMut() -> T,
) -> AuditReport {
    let max_wall = Duration::from_millis(sandbox.policy().timeout_ms) + Duration::from_secs(1);
    audit_guests_with(suite, max_wall, |g| {
        let bytes = g.bytes();
        let result = if g.is_component() {
            sandbox
                .compile_component(&bytes)
                .and_then(|c| sandbox.run_component(&c, b"", data()))
        } else {
            sandbox
                .compile(&bytes)
                .and_then(|m| sandbox.run(&m, "_start", b"", data()))
        };
        observe(&result)
    })
}

/// Reads the monotonic clock this many times in [`timer_resolution`].
const TIMER_READS: u32 = 100_000;

/// Measures the finest timer a guest can build under `sandbox`'s policy: the
/// smallest nonzero step of the WASI monotonic clock over 100,000 reads.
///
/// Timing side channels need steps of tens of nanoseconds; the default
/// [`Policy::clock_resolution_ns`](crate::Policy::clock_resolution_ns) keeps
/// it at 100 µs or more. `Ok(None)` means the guest has no clock (WASI off)
/// or the clock never moved during the reads.
pub fn timer_resolution<T: Send + 'static>(
    sandbox: &Sandbox<T>,
    data: T,
) -> Result<Option<Duration>, Error> {
    if sandbox.policy().wasi.is_none() {
        return Ok(None);
    }
    let wat = format!(
        r#"(module
  (import "wasi_snapshot_preview1" "clock_time_get" (func $now (param i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "_start") (local $i i32) (local $prev i64) (local $t i64) (local $min i64)
    (local.set $min (i64.const -1))
    (drop (call $now (i32.const 1) (i64.const 1) (i32.const 0)))
    (local.set $prev (i64.load (i32.const 0)))
    (loop $l
      (drop (call $now (i32.const 1) (i64.const 1) (i32.const 0)))
      (local.set $t (i64.load (i32.const 0)))
      (if (i32.and (i64.ne (local.get $t) (local.get $prev))
                   (i64.lt_u (i64.sub (local.get $t) (local.get $prev)) (local.get $min)))
        (then (local.set $min (i64.sub (local.get $t) (local.get $prev)))))
      (local.set $prev (local.get $t))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const {TIMER_READS}))))
    (i64.store (i32.const 16) (local.get $min))
    (i32.store (i32.const 32) (i32.const 16))
    (i32.store (i32.const 36) (i32.const 8))
    (drop (call $write (i32.const 1) (i32.const 32) (i32.const 1) (i32.const 40)))))"#
    );
    let m = sandbox.compile(wat.as_bytes())?;
    let r = sandbox.run(&m, "_start", b"", data)?;
    r.exit_code()?;
    let bytes: [u8; 8] = r
        .stdout
        .get(..8)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Trap("timer probe wrote no result".into()))?;
    Ok(match u64::from_le_bytes(bytes) {
        u64::MAX => None,
        ns => Some(Duration::from_nanos(ns)),
    })
}

/// Converts a `hostbound` result into an [`Observed`].
pub fn observe<T>(result: &Result<RunReport<T>, Error>) -> Observed {
    match result {
        Ok(r) => match &r.outcome {
            Outcome::Exited(c) => Observed::Exit(*c),
            Outcome::Violation(v) => Observed::Violation(stop(v.kind())),
            Outcome::Trap(_) => Observed::Trap,
        },
        Err(Error::Violation(v)) => Observed::Violation(stop(v.kind())),
        Err(Error::InvalidModule(_)) => Observed::Invalid,
        Err(e) => Observed::Other(e.to_string()),
    }
}

/// The audit's runtime-neutral name for a `hostbound` violation.
pub fn stop(kind: ViolationKind) -> Stop {
    match kind {
        ViolationKind::ImportDenied => Stop::ImportDenied,
        ViolationKind::ModuleTooLarge => Stop::ModuleTooLarge,
        ViolationKind::FuelExhausted => Stop::FuelExhausted,
        ViolationKind::Timeout | ViolationKind::CompileTimeout => Stop::Timeout,
        ViolationKind::MemoryBudget | ViolationKind::SharedBudget => Stop::MemoryLimit,
        ViolationKind::TableLimit => Stop::TableLimit,
        ViolationKind::StackOverflow => Stop::StackOverflow,
        ViolationKind::ResourceLimit => Stop::ResourceLimit,
        ViolationKind::HostcallTooLarge => Stop::HostcallTooLarge,
    }
}
