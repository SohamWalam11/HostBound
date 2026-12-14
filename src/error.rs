//! Structured errors. A [`Violation`] means the guest hit a policy limit and
//! was stopped; the host is unaffected.

use std::fmt;

/// A policy failed [`Policy::validate`](crate::Policy::validate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    /// Every `(field, problem)` found.
    pub problems: Vec<(&'static str, String)>,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (field, msg)) in self.problems.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{field}: {msg}")?;
        }
        Ok(())
    }
}

impl std::error::Error for PolicyError {}

/// One import that the policy refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeniedImport {
    /// Import module, such as `"env"`.
    pub module: String,
    /// Import name, such as `"system"`.
    pub name: String,
    /// Why it was refused.
    pub reason: &'static str,
}

/// The guest exceeded a limit or asked for something the policy forbids.
///
/// Every variant is a contained failure: the guest's store is discarded and
/// the host keeps running.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Violation {
    /// The module imports things the policy does not grant. Found before
    /// instantiation; no guest code ran.
    #[error("module imports not granted by policy: {}", fmt_denied(.0))]
    ImportDenied(Vec<DeniedImport>),
    /// The module binary is larger than `max_module_bytes`.
    #[error("module is {actual} bytes, limit is {limit}")]
    ModuleTooLarge {
        /// Configured limit.
        limit: usize,
        /// Actual size.
        actual: usize,
    },
    /// Compiling the module in a worker process took longer than allowed
    /// ([`Sandbox::compile_isolated`](crate::Sandbox::compile_isolated)).
    #[error("compiling the module took longer than {limit_ms} ms")]
    CompileTimeout {
        /// Configured limit.
        limit_ms: u64,
    },
    /// All fuel was consumed.
    #[error("fuel exhausted (limit {limit})")]
    FuelExhausted {
        /// Fuel granted for the run.
        limit: u64,
    },
    /// The wall-clock limit passed.
    #[error("timed out after {limit_ms} ms")]
    Timeout {
        /// Configured limit.
        limit_ms: u64,
    },
    /// Guest memory growth or host allocations would exceed the shared
    /// byte budget.
    #[error("memory budget exceeded: {requested} more bytes requested, {used} of {limit} in use")]
    MemoryBudget {
        /// Budget size.
        limit: u64,
        /// Bytes charged before this request.
        used: u64,
        /// Bytes this request needed.
        requested: u64,
    },
    /// Guest memory growth or host allocations would push the runs sharing
    /// a [`SharedBudget`](crate::SharedBudget) past its limit.
    #[error(
        "shared budget exceeded: {requested} more bytes requested, {used} of {limit} in use by all runs"
    )]
    SharedBudget {
        /// Shared budget size.
        limit: u64,
        /// Bytes charged by all runs before this request.
        used: u64,
        /// Bytes this request needed.
        requested: u64,
    },
    /// A table would exceed `max_table_elements`.
    #[error("table would grow to {requested} elements, limit is {limit}")]
    TableLimit {
        /// Configured limit.
        limit: u64,
        /// Requested size.
        requested: u64,
    },
    /// The guest exhausted its stack.
    #[error("guest stack overflow")]
    StackOverflow,
    /// The guest holds the maximum number of WASI handles
    /// (`wasi.max_resources`) and tried to open another.
    #[error("WASI handle limit reached ({limit})")]
    ResourceLimit {
        /// Configured limit.
        limit: usize,
    },
    /// One host call tried to move more data than `max_hostcall_bytes`.
    #[error("host call tried to copy more than {limit} bytes{}", fmt_requested(.requested))]
    HostcallTooLarge {
        /// Configured limit.
        limit: usize,
        /// Bytes requested, when known.
        requested: Option<usize>,
    },
}

/// Field-less form of [`Violation`], for matching and assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ViolationKind {
    /// See [`Violation::ImportDenied`].
    ImportDenied,
    /// See [`Violation::ModuleTooLarge`].
    ModuleTooLarge,
    /// See [`Violation::CompileTimeout`].
    CompileTimeout,
    /// See [`Violation::FuelExhausted`].
    FuelExhausted,
    /// See [`Violation::Timeout`].
    Timeout,
    /// See [`Violation::MemoryBudget`].
    MemoryBudget,
    /// See [`Violation::SharedBudget`].
    SharedBudget,
    /// See [`Violation::TableLimit`].
    TableLimit,
    /// See [`Violation::StackOverflow`].
    StackOverflow,
    /// See [`Violation::ResourceLimit`].
    ResourceLimit,
    /// See [`Violation::HostcallTooLarge`].
    HostcallTooLarge,
}

impl Violation {
    /// The variant without its data.
    pub fn kind(&self) -> ViolationKind {
        match self {
            Self::ImportDenied(_) => ViolationKind::ImportDenied,
            Self::ModuleTooLarge { .. } => ViolationKind::ModuleTooLarge,
            Self::CompileTimeout { .. } => ViolationKind::CompileTimeout,
            Self::FuelExhausted { .. } => ViolationKind::FuelExhausted,
            Self::Timeout { .. } => ViolationKind::Timeout,
            Self::MemoryBudget { .. } => ViolationKind::MemoryBudget,
            Self::SharedBudget { .. } => ViolationKind::SharedBudget,
            Self::TableLimit { .. } => ViolationKind::TableLimit,
            Self::StackOverflow => ViolationKind::StackOverflow,
            Self::ResourceLimit { .. } => ViolationKind::ResourceLimit,
            Self::HostcallTooLarge { .. } => ViolationKind::HostcallTooLarge,
        }
    }
}

fn fmt_requested(requested: &Option<usize>) -> String {
    requested.map_or_else(String::new, |n| format!(" ({n} requested)"))
}

fn fmt_denied(list: &[DeniedImport]) -> String {
    list.iter()
        .map(|d| format!("{}::{} ({})", d.module, d.name, d.reason))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Everything a sandbox operation can fail with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The policy is invalid. Nothing was run.
    #[error("invalid policy: {0}")]
    Policy(#[from] PolicyError),
    /// The guest broke a policy limit and was stopped.
    #[error("sandbox violation: {0}")]
    Violation(#[from] Violation),
    /// The bytes are not a valid Wasm module.
    #[error("invalid module: {0}")]
    InvalidModule(String),
    /// The guest trapped for a reason that is not a policy limit, such as
    /// `unreachable` or an out-of-bounds access. Contained.
    #[error("guest trapped: {0}")]
    Trap(String),
    /// The host side could not be set up, for example a preopen directory
    /// is missing or the engine could not be created.
    #[error("sandbox setup failed: {0}")]
    Setup(String),
    /// The entry export is missing or has the wrong type.
    #[error("entry point: {0}")]
    Entry(String),
}

impl Error {
    /// The violation kind, if this error is a policy violation.
    pub fn violation_kind(&self) -> Option<ViolationKind> {
        match self {
            Self::Violation(v) => Some(v.kind()),
            _ => None,
        }
    }
}
