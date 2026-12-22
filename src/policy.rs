//! Sandbox policy: every limit and permission a guest runs under.
//!
//! A [`Policy`] is plain data. It is checked once by [`Policy::validate`]
//! (called by [`Sandbox::new`](crate::Sandbox::new)) and then enforced by the
//! runtime layer. Nothing here is a runtime guarantee on its own.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::error::PolicyError;

/// One WebAssembly page, in bytes.
pub const WASM_PAGE: u64 = 64 * 1024;

/// Minimum number of WASI resource-table slots a policy may configure.
///
/// WASI p1 places stdin, stdout, stderr and every preopen in the table before
/// the guest runs, so a smaller table could not even start the guest.
pub const MIN_WASI_RESOURCES: usize = 8;

/// Limits and permissions for running one untrusted guest.
///
/// [`Policy::default`] is the strict profile: WASI is off, every limit is
/// small, and nothing outside the guest's own memory is reachable.
/// Loosen only the fields a workload needs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default, deny_unknown_fields))]
pub struct Policy {
    /// Wasmtime fuel granted per run. Roughly one unit per Wasm instruction.
    /// Fuel counts only guest code; time spent in host calls is bounded by
    /// [`Policy::timeout_ms`] instead.
    pub fuel: u64,

    /// Wall-clock limit for instantiation plus execution, in milliseconds.
    /// It also cancels WASI host calls that block, such as `poll_oneoff`
    /// sleeps. It cannot preempt a custom host function that blocks its
    /// thread.
    pub timeout_ms: u64,

    /// Shared byte budget per run. It is charged for guest linear-memory
    /// growth, table growth, and every allocation a host function reports
    /// through [`HostBudget::charge`](crate::HostBudget::charge).
    pub memory_budget_bytes: u64,

    /// Maximum elements in any single table.
    pub max_table_elements: u64,

    /// Maximum Wasm instances per run.
    pub max_instances: usize,
    /// Maximum tables per run.
    pub max_tables: usize,
    /// Maximum linear memories per run.
    pub max_memories: usize,

    /// Maximum native stack, in bytes, that guest code may use before it
    /// traps with a stack overflow.
    pub max_wasm_stack_bytes: usize,

    /// Largest module binary, in bytes, that will be compiled. Compilation
    /// runs in the host and cannot be interrupted, so this bounds it.
    pub max_module_bytes: usize,

    /// Maximum bytes a guest may make the host copy in one host call
    /// (Wasmtime "hostcall fuel"). Wasmtime's default is 128 MiB.
    pub max_hostcall_bytes: usize,

    /// Bytes of stdout kept per run. Writes past this fail and the report
    /// marks the stream truncated.
    pub stdout_limit_bytes: usize,
    /// Bytes of stderr kept per run.
    pub stderr_limit_bytes: usize,

    /// Function imports the guest may use besides WASI, as `(module, name)`.
    /// Each must also be registered with
    /// [`Sandbox::host_fn`](crate::Sandbox::host_fn). Registration alone does
    /// not grant access.
    pub allowed_host_imports: BTreeSet<(String, String)>,

    /// WASI preview 1 access. `None` (the default) means a guest that
    /// imports any WASI function is rejected before it runs.
    pub wasi: Option<WasiPolicy>,

    /// Makes WASI clocks and randomness reproducible. With `Some(seed)`, the
    /// wall clock starts at 2000-01-01T00:00:00Z, both clocks advance 1 µs
    /// per read, and random bytes come from a stream derived from `seed`. Together with
    /// fuel, the same guest and input then produce the same output on every
    /// run. Not suitable for guests that need real secrets.
    pub deterministic_seed: Option<u64>,

    /// Resolution of the WASI clocks the guest sees, in nanoseconds. With
    /// `Some(res)` both clocks advance in steps of `res`, at secretly jittered
    /// moments, so a guest cannot build the fine timer that timing side
    /// channels (Spectre, cache attacks) need. The default, 100 µs, matches
    /// what browsers give untrusted scripts. `None` gives the host's full
    /// precision. Ignored when [`Policy::deterministic_seed`] is set, whose
    /// virtual clocks leak no host timing at all.
    pub clock_resolution_ns: Option<u64>,

    /// Reuse compiled code across processes through Wasmtime's on-disk
    /// compilation cache, in the user's cache directory (the same cache and trust
    /// model as the `wasmtime` CLI), keyed by module contents and engine
    /// settings. Needs the `cache` cargo feature. Off by default. Anyone who
    /// can write to that directory can make the host run native code, so
    /// enable it only where the user's cache directory is private to them.
    pub compile_cache: bool,

    /// How guest CPU time is bounded. [`CpuLimit::Fuel`] (the default) is a
    /// deterministic instruction count. [`CpuLimit::Epoch`] bounds guest code by
    /// [`Policy::timeout_ms`] alone and is cheaper on tight loops.
    pub cpu_limit: CpuLimit,

    /// Which compiler turns Wasm into native code. [`Compiler::Cranelift`] (the
    /// default) produces fast code. [`Compiler::Winch`] compiles faster and runs
    /// slower; it needs the `winch` cargo feature.
    pub compiler: Compiler,

    /// Number of concurrent core-module runs to keep resources for in a
    /// Wasmtime pooling allocator. `0` (the default) allocates per run.
    ///
    /// The pool keeps async stacks and instance slots between runs, which
    /// mostly saves time on Linux and macOS. Limits and outcomes do not change:
    /// a module the pool cannot hold, a sandbox with custom host functions and
    /// components all use per-run allocation. A run started while every slot is
    /// busy waits for one to free up. Each slot reserves virtual address space
    /// (several GiB per memory on 64-bit hosts) but commits memory only as used.
    pub instance_pool: u32,

    /// Fuel charged for each host call, on top of the guest's own
    /// instructions, and once more for each `poll_oneoff` subscription. `0`
    /// (the default) charges nothing. Applies to [`CpuLimit::Fuel`] only.
    ///
    /// Fuel counts guest instructions. Time a guest spends inside host calls
    /// is bounded by [`Policy::timeout_ms`] but not by fuel: a loop of cheap
    /// calls can spend 1,000 to 500,000 times more time per unit of fuel than
    /// guest code does (`path_filestat_get` and `poll_oneoff` are the worst).
    /// Set this so fuel also bounds host work: about 3,000 per microsecond a
    /// call may take keeps a call as cheap per unit of fuel as guest code.
    /// [`RunReport::fuel_consumed`](crate::RunReport::fuel_consumed) includes
    /// the charges.
    pub host_call_fuel: u64,
}

/// How guest CPU time is bounded (see [`Policy::cpu_limit`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum CpuLimit {
    /// Wasmtime fuel: [`Policy::fuel`] instructions, and the timeout. The
    /// result is the same on every machine, and
    /// [`RunReport::fuel_consumed`](crate::RunReport::fuel_consumed) measures
    /// the cost.
    #[default]
    Fuel,
    /// Epoch interruption: guest code checks a counter at loop heads and
    /// function entries and stops at [`Policy::timeout_ms`]. Fuel is not
    /// counted, so `fuel_consumed` is `0`, the stopping point depends on the
    /// machine, and it cannot be combined with
    /// [`Policy::deterministic_seed`].
    Epoch,
}

/// Which compiler a sandbox uses (see [`Policy::compiler`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Compiler {
    /// Cranelift, Wasmtime's optimizing compiler.
    #[default]
    Cranelift,
    /// Winch, Wasmtime's baseline compiler. Needs the `winch` cargo feature.
    Winch,
}

/// WASI preview 1 permissions.
///
/// Network access is always denied: WASI p1 guests cannot open sockets, and
/// the context is also built with TCP, UDP and name lookup disabled.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default, deny_unknown_fields))]
pub struct WasiPolicy {
    /// Arguments passed to the guest. The first is conventionally its name.
    pub args: Vec<String>,
    /// Environment variables visible to the guest. Nothing is inherited.
    pub env: Vec<(String, String)>,
    /// Host directories the guest may access. Empty means no filesystem.
    pub preopens: Vec<Preopen>,
    /// WASI function names that are rejected even though WASI is enabled,
    /// for example `"poll_oneoff"` or `"path_open"`.
    pub denied_functions: BTreeSet<String>,
    /// Maximum live WASI handles (files, directories, streams). Wasmtime's
    /// default is 1,000,000.
    pub max_resources: usize,
    /// Largest single `random_get` request, in bytes. Wasmtime's default is
    /// 64 MiB.
    pub max_random_bytes: u64,
    /// Largest single file read or write buffer the host allocates, in bytes.
    pub max_io_bytes: usize,
    /// Bytes a WASI preview 1 guest may write to files in its preopens over
    /// one run, counted as written (rewriting a block counts again). A write
    /// that would exceed it fails with `EDQUOT`. Stdout and stderr are not
    /// counted; they have their own limits.
    pub max_bytes_written: u64,
    /// Files, directories and links a WASI preview 1 guest may create in its
    /// preopens over one run. Creating more fails with `EDQUOT`.
    pub max_files_created: u64,
    /// Network destinations a WASI 0.2 component may use. Empty (the default)
    /// means no network: `wasi:sockets` still links, but every socket
    /// operation fails. Each entry is an address or CIDR block with an optional
    /// port:
    /// - `127.0.0.1:8080`
    /// - `10.0.0.0/8`
    /// - `10.0.0.0/8:443`
    /// - `::1`
    /// - `[fd00::/8]:443`
    ///
    /// WASI preview 1 modules cannot open sockets either way.
    pub network: Vec<String>,
    /// Let a component resolve host names (`wasi:sockets/ip-name-lookup`).
    /// The addresses it then connects to must still match `network`.
    pub allow_name_lookup: bool,
}

/// A host directory exposed to the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Preopen {
    /// Directory on the host. It must exist when a run starts.
    pub host_path: PathBuf,
    /// Name the guest sees, such as `"."` or `"/data"`.
    pub guest_path: String,
    /// When `true`, the guest cannot create, modify or delete anything.
    pub read_only: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            fuel: 500_000_000,
            timeout_ms: 5_000,
            memory_budget_bytes: 64 * 1024 * 1024,
            max_table_elements: 10_000,
            max_instances: 1,
            max_tables: 4,
            max_memories: 1,
            max_wasm_stack_bytes: 512 * 1024,
            max_module_bytes: 16 * 1024 * 1024,
            max_hostcall_bytes: 1024 * 1024,
            stdout_limit_bytes: 1024 * 1024,
            stderr_limit_bytes: 64 * 1024,
            allowed_host_imports: BTreeSet::new(),
            wasi: None,
            deterministic_seed: None,
            clock_resolution_ns: Some(100_000),
            compile_cache: false,
            cpu_limit: CpuLimit::Fuel,
            compiler: Compiler::Cranelift,
            instance_pool: 0,
            host_call_fuel: 0,
        }
    }
}

impl Default for WasiPolicy {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            env: Vec::new(),
            preopens: Vec::new(),
            denied_functions: BTreeSet::new(),
            max_resources: 256,
            max_random_bytes: 64 * 1024,
            max_io_bytes: 64 * 1024,
            max_bytes_written: 64 * 1024 * 1024,
            max_files_created: 1_000,
            network: Vec::new(),
            allow_name_lookup: false,
        }
    }
}

/// Upper bound for [`Policy::timeout_ms`]: one hour.
pub(crate) const MAX_TIMEOUT_MS: u64 = 60 * 60 * 1000;
/// Bounds for [`Policy::max_wasm_stack_bytes`].
pub(crate) const MIN_STACK: usize = 16 * 1024;
pub(crate) const MAX_STACK: usize = 64 * 1024 * 1024;
/// Upper bound for [`Policy::instance_pool`]. Each slot reserves virtual
/// address space, so a larger pool could exhaust it.
const MAX_POOL: u32 = 1024;

impl Policy {
    /// The strict profile. Same as [`Policy::default`].
    pub fn strict() -> Self {
        Self::default()
    }

    /// Turns on WASI with the strict [`WasiPolicy::default`] and returns it
    /// for further changes.
    pub fn enable_wasi(&mut self) -> &mut WasiPolicy {
        self.wasi.get_or_insert_with(WasiPolicy::default)
    }

    /// Grants the guest one host function import.
    pub fn allow_host_import(&mut self, module: &str, name: &str) -> &mut Self {
        self.allowed_host_imports
            .insert((module.to_owned(), name.to_owned()));
        self
    }

    /// Each numeric field with whether its value is out of range, in the
    /// order [`validate`](Self::validate) reports them. Kept free of strings
    /// so the proofs can check it for every value.
    pub(crate) fn numeric_checks(&self) -> [(&'static str, bool); 8] {
        [
            ("fuel", self.fuel == 0),
            (
                "timeout_ms",
                self.timeout_ms == 0 || self.timeout_ms > MAX_TIMEOUT_MS,
            ),
            ("memory_budget_bytes", self.memory_budget_bytes < WASM_PAGE),
            ("max_instances", self.max_instances == 0),
            (
                "max_wasm_stack_bytes",
                !(MIN_STACK..=MAX_STACK).contains(&self.max_wasm_stack_bytes),
            ),
            ("max_module_bytes", self.max_module_bytes == 0),
            ("clock_resolution_ns", self.clock_resolution_ns == Some(0)),
            ("max_hostcall_bytes", self.max_hostcall_bytes == 0),
        ]
    }

    /// Checks every field and returns all problems found, not just the first.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let mut problems = Vec::new();
        let mut bad = |field: &'static str, msg: String| problems.push((field, msg));

        for (field, out_of_range) in self.numeric_checks() {
            if out_of_range {
                let rule = match field {
                    "timeout_ms" => format!("must be between 1 and {MAX_TIMEOUT_MS}"),
                    "memory_budget_bytes" => {
                        format!("must be at least one Wasm page ({WASM_PAGE} bytes)")
                    }
                    "max_instances" => "must be at least 1".into(),
                    "max_wasm_stack_bytes" => {
                        format!("must be between {MIN_STACK} and {MAX_STACK}")
                    }
                    "clock_resolution_ns" => {
                        "must be at least 1 (or None for full precision)".into()
                    }
                    _ => "must be greater than 0".into(),
                };
                bad(field, rule);
            }
        }
        if self.compile_cache && !cfg!(feature = "cache") {
            bad(
                "compile_cache",
                "needs hostbound built with the `cache` feature".into(),
            );
        }
        if self.compiler == Compiler::Winch && !cfg!(feature = "winch") {
            bad(
                "compiler",
                "`winch` needs hostbound built with the `winch` feature".into(),
            );
        }
        if self.cpu_limit == CpuLimit::Epoch && self.deterministic_seed.is_some() {
            bad(
                "cpu_limit",
                "`epoch` does not count fuel, so runs cannot be reproduced; use `fuel` with `deterministic_seed`".into(),
            );
        }
        if self.cpu_limit == CpuLimit::Epoch && self.host_call_fuel > 0 {
            bad(
                "host_call_fuel",
                "`epoch` does not count fuel; use `fuel` to charge host calls".into(),
            );
        }
        if self.instance_pool > MAX_POOL {
            bad("instance_pool", format!("must be at most {MAX_POOL}"));
        }
        for (module, name) in &self.allowed_host_imports {
            if module.is_empty() || name.is_empty() {
                bad(
                    "allowed_host_imports",
                    "module and name must be non-empty".into(),
                );
            }
            if is_wasi_module(module) {
                bad(
                    "allowed_host_imports",
                    format!("`{module}` is WASI; configure it through `wasi` instead"),
                );
            }
        }

        if let Some(wasi) = &self.wasi {
            let min = MIN_WASI_RESOURCES + wasi.preopens.len();
            if wasi.max_resources < min {
                bad(
                    "wasi.max_resources",
                    format!("must be at least {min} (stdio + preopens + headroom)"),
                );
            }
            if wasi.max_io_bytes == 0 {
                bad("wasi.max_io_bytes", "must be greater than 0".into());
            }
            for (key, _) in &wasi.env {
                if key.is_empty() || key.contains('=') || key.contains('\0') {
                    bad("wasi.env", format!("invalid variable name {key:?}"));
                }
            }
            for g in &wasi.network {
                if let Err(e) = crate::network::Grant::parse(g) {
                    bad("wasi.network", e);
                }
            }
            if wasi.allow_name_lookup && wasi.network.is_empty() {
                bad(
                    "wasi.allow_name_lookup",
                    "name lookup needs at least one `network` grant to connect to".into(),
                );
            }
            let mut seen = BTreeSet::new();
            for p in &wasi.preopens {
                if p.guest_path.is_empty() {
                    bad("wasi.preopens", "guest_path must be non-empty".into());
                }
                if !seen.insert(p.guest_path.as_str()) {
                    bad(
                        "wasi.preopens",
                        format!("guest_path {:?} is listed twice", p.guest_path),
                    );
                }
            }
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(PolicyError { problems })
        }
    }
}

/// Returns `true` for import modules served by WASI preview 1.
pub(crate) fn is_wasi_module(module: &str) -> bool {
    module == "wasi_snapshot_preview1" || module == "wasi_unstable"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_valid() {
        assert_eq!(Policy::default().validate(), Ok(()));
    }

    #[test]
    fn default_has_no_wasi_and_no_imports() {
        let p = Policy::default();
        assert!(p.wasi.is_none());
        assert!(p.allowed_host_imports.is_empty());
    }

    #[test]
    fn reports_every_problem() {
        let p = Policy {
            fuel: 0,
            timeout_ms: 0,
            memory_budget_bytes: 1,
            ..Policy::default()
        };
        let err = p.validate().unwrap_err();
        let fields: Vec<_> = err.problems.iter().map(|(f, _)| *f).collect();
        assert_eq!(fields, ["fuel", "timeout_ms", "memory_budget_bytes"]);
    }

    #[test]
    fn rejects_tiny_resource_table() {
        let mut p = Policy::default();
        p.enable_wasi().max_resources = 2;
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_preopen() {
        let mut p = Policy::default();
        let pre = Preopen {
            host_path: ".".into(),
            guest_path: "/d".into(),
            read_only: true,
        };
        p.enable_wasi().preopens = vec![pre.clone(), pre];
        assert!(p.validate().is_err());
    }

    #[test]
    fn epoch_cannot_be_deterministic() {
        let p = Policy {
            cpu_limit: CpuLimit::Epoch,
            deterministic_seed: Some(1),
            ..Policy::default()
        };
        assert!(p.validate().is_err());
        let p = Policy {
            cpu_limit: CpuLimit::Epoch,
            ..Policy::default()
        };
        assert_eq!(p.validate(), Ok(()));
    }

    #[test]
    fn rejects_huge_pool() {
        let p = Policy {
            instance_pool: MAX_POOL + 1,
            ..Policy::default()
        };
        assert!(p.validate().is_err());
    }

    #[cfg(not(feature = "winch"))]
    #[test]
    fn winch_needs_the_feature() {
        let p = Policy {
            compiler: Compiler::Winch,
            ..Policy::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_wasi_as_host_import() {
        let mut p = Policy::default();
        p.allow_host_import("wasi_snapshot_preview1", "fd_write");
        assert!(p.validate().is_err());
    }

    #[cfg(not(feature = "cache"))]
    #[test]
    fn compile_cache_needs_the_feature() {
        let p = Policy {
            compile_cache: true,
            ..Policy::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_bad_env_key() {
        let mut p = Policy::default();
        p.enable_wasi().env = vec![("A=B".into(), "x".into())];
        assert!(p.validate().is_err());
    }
}
