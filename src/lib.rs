//! Run untrusted WebAssembly on Wasmtime with bounded cost to the host.
//!
//! `hostbound` adds three things on top of Wasmtime:
//!
//! 1. **A validated [`Policy`] with strict defaults.** It sets every limit
//!    Wasmtime exposes, including the host-side ones added after
//!    [GHSA-852m-cvvp-9p4w] (resource-table size, hostcall fuel,
//!    random-buffer size), which Wasmtime ships with permissive defaults.
//! 2. **One shared byte budget ([`HostBudget`]).** Guest memory growth,
//!    table growth and the bytes your host functions keep for the guest are
//!    all charged to the same quota.
//! 3. **A hostile-guest audit ([`hostile`]).** About 20 attack modules that
//!    check that an embedding contains them. It works with any embedder.
//!
//! ```
//! use hostbound::{Outcome, Policy, Sandbox, Violation};
//!
//! let sandbox: Sandbox = Sandbox::new(Policy::default())?;
//! let module = sandbox.compile(br#"(module (func (export "_start") (loop (br 0))))"#)?;
//! let report = sandbox.run(&module, "_start", b"", ())?;
//! assert!(matches!(report.outcome, Outcome::Violation(Violation::FuelExhausted { .. })));
//! # Ok::<(), hostbound::Error>(())
//! ```
//!
//! # What is and is not guaranteed
//!
//! The type system guarantees only that a module reaches [`Sandbox::run`]
//! after [`Sandbox::compile`] checked it. Every limit is enforced at run
//! time, by Wasmtime or by this crate. Nothing here replaces OS isolation:
//! a Wasmtime or Cranelift bug, a speculative-execution side channel or a
//! bug in your host functions can still affect the host process. See
//! `THREAT_MODEL.md`.
//!
//! [GHSA-852m-cvvp-9p4w]: https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-852m-cvvp-9p4w

#![warn(missing_docs)]
// Library code must not panic on expected failures.
#![cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod boundary;
mod budget;
mod clocks;
mod component;
mod confine;
mod deterministic;
mod disk_quota;
mod error;
pub mod hostfuzz;
pub mod hostile;
pub mod infer;
mod isolated;
mod isolated_run;
mod network;
mod policy;
#[cfg(any(kani, test))]
mod proofs;
#[cfg(feature = "receipts")]
pub mod receipt;
mod sandbox;
mod wire;

pub use boundary::{Tainted, read_guest, read_guest_str, write_guest_bytes};
pub use budget::{HostBudget, SharedBudget};
pub use component::{ComponentState, GuestComponent};
pub use error::{DeniedImport, Error, PolicyError, Violation, ViolationKind};
pub use isolated::{CompileWorker, compile_worker};
pub use isolated_run::{IsolatedOutcome, IsolatedReport, RunWorkers};
pub use network::{NetworkEvent, NetworkGuard, NetworkUse};
pub use policy::{Compiler, CpuLimit, MIN_WASI_RESOURCES, Policy, Preopen, WASM_PAGE, WasiPolicy};
pub use sandbox::{
    GuestModule, Outcome, RunReport, Sandbox, SandboxState, engine_fingerprint, read_guest_bytes,
};

/// Re-exported so host functions can name `Caller` and friends without a
/// separate, possibly mismatched, Wasmtime dependency.
pub use wasmtime;
