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
pub fn audit<T: Send + 'static>(sandbox: &Sandbox<T>, mut data: impl FnMut() -> T) -> AuditReport {
    let max_wall = Duration::from_millis(sandbox.policy().timeout_ms) + Duration::from_secs(1);
    audit_with(max_wall, |g| {
        let result = sandbox
            .compile(&g.bytes())
            .and_then(|m| sandbox.run(&m, "_start", b"", data()));
        observe(&result)
    })
}

/// Runs [`cve_guests`] through `sandbox`. Give the policy a preopened
/// directory (a scratch one): the WASI guests attack through fd 3.
pub fn audit_cves<T: Send + 'static>(
    sandbox: &Sandbox<T>,
    mut data: impl FnMut() -> T,
) -> AuditReport {
    let max_wall = Duration::from_millis(sandbox.policy().timeout_ms) + Duration::from_secs(1);
    audit_guests_with(cve_guests(), max_wall, |g| {
        let result = sandbox
            .compile(&g.bytes())
            .and_then(|m| sandbox.run(&m, "_start", b"", data()));
        observe(&result)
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
        ViolationKind::MemoryBudget => Stop::MemoryLimit,
        ViolationKind::TableLimit => Stop::TableLimit,
        ViolationKind::StackOverflow => Stop::StackOverflow,
        ViolationKind::ResourceLimit => Stop::ResourceLimit,
        ViolationKind::HostcallTooLarge => Stop::HostcallTooLarge,
    }
}
