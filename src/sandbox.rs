//! The Wasmtime adapter: turns a [`Policy`] into engine, linker and store
//! settings, checks modules before they run, and classifies how runs end.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use wasmtime::component::ResourceTableError;
use wasmtime::{
    AsContextMut, Caller, Config, Engine, ExternType, IntoFunc, Linker, Module, Store, Trap,
};
use wasmtime_wasi::p1::{self, WasiP1Ctx};
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::{FsPerms, I32Exit, WasiCtxBuilder, WasiView};

use crate::budget::{HostBudget, Limiter};
use crate::error::{DeniedImport, Error, Violation};
use crate::policy::{Policy, is_wasi_module};

/// Fuel a guest burns between yields to the Tokio runtime. Each yield lets
/// `tokio::time::timeout` check the wall-clock deadline, so this bounds how
/// long guest code runs past it: about 100k instructions, well under 1 ms.
/// Yielding reuses the fuel check compiled into the guest, so unlike epoch
/// interruption it adds no code to loops.
const YIELD_FUEL: u64 = 100_000;

/// Stack left for host code (WASI, Wasmtime libcalls) on top of the guest's
/// own stack limit. Matches Wasmtime's default gap (2 MiB - 512 KiB).
const HOST_STACK_HEADROOM: usize = 1536 * 1024;

/// Name of the WASI p1 import module.
const WASI_P1: &str = "wasi_snapshot_preview1";

/// Runs untrusted Wasm modules under one [`Policy`].
///
/// Create one `Sandbox` per policy and reuse it: it owns a Wasmtime engine
/// and a background thread that drives timeouts. Every run gets a fresh
/// store, so guests share nothing.
///
/// `T` is embedder state that host functions can reach through
/// [`SandboxState::data_mut`].
pub struct Sandbox<T: Send + 'static = ()> {
    pub(crate) engine: Engine,
    pub(crate) linker: Linker<SandboxState<T>>,
    /// WASI 0.2 linker for components; `None` when the policy disables WASI.
    pub(crate) component_linker:
        Option<wasmtime::component::Linker<crate::component::ComponentState<T>>>,
    pub(crate) policy: Policy,
    /// `(module, name)` of every function the linker can supply.
    pub(crate) provided: BTreeSet<(String, String)>,
    /// Called for every socket address a component uses (see
    /// [`Sandbox::on_network`]).
    network_hook: Option<crate::network::Hook>,
    pub(crate) shared_budget: Option<crate::SharedBudget>,
    /// Built by [`Sandbox::new_pooled`].
    pooled: bool,
}

/// A module that passed size, validity and import checks for one sandbox.
///
/// Only [`Sandbox::compile`] creates this type, so a module cannot reach
/// [`Sandbox::run`] without being checked.
#[derive(Clone)]
pub struct GuestModule {
    module: Module,
}

impl GuestModule {
    /// The compiled Wasmtime module.
    pub fn module(&self) -> &Module {
        &self.module
    }
}

/// Per-run store data. Host functions receive it through `Caller`.
pub struct SandboxState<T> {
    pub(crate) wasi: WasiP1Ctx,
    pub(crate) disk: crate::disk_quota::DiskQuota,
    limiter: Limiter,
    max_hostcall_bytes: usize,
    host_violation: Option<Violation>,
    data: T,
}

impl<T> SandboxState<T> {
    /// Embedder state.
    pub fn data(&self) -> &T {
        &self.data
    }

    /// Embedder state, mutable.
    pub fn data_mut(&mut self) -> &mut T {
        &mut self.data
    }

    /// The run's shared byte budget.
    pub fn budget(&self) -> &HostBudget {
        &self.limiter.budget
    }

    /// Charges `bytes` the host keeps on the guest's behalf. On failure,
    /// return the error from the host function to stop the guest; the run
    /// then reports [`Violation::MemoryBudget`].
    pub fn charge(&mut self, bytes: u64) -> wasmtime::Result<()> {
        self.limiter.charge(bytes).map_err(|v| self.record(v))
    }

    /// Returns `bytes` earlier charged with [`SandboxState::charge`].
    pub fn release(&mut self, bytes: u64) {
        self.limiter.release(bytes);
    }

    pub(crate) fn max_hostcall_bytes(&self) -> usize {
        self.max_hostcall_bytes
    }

    pub(crate) fn record(&mut self, v: Violation) -> wasmtime::Error {
        self.host_violation.get_or_insert_with(|| v.clone());
        wasmtime::Error::new(v)
    }
}

/// Copies `len` bytes at `ptr` out of the guest's exported `memory`.
///
/// Refuses requests larger than the policy's `max_hostcall_bytes` before
/// allocating, and refuses out-of-bounds ranges. Prefer
/// [`read_guest`](crate::read_guest), which returns the bytes as
/// [`Tainted`](crate::Tainted) so the host must check them before use.
pub fn read_guest_bytes<T>(
    caller: &mut Caller<'_, SandboxState<T>>,
    ptr: u32,
    len: u32,
) -> wasmtime::Result<Vec<u8>> {
    crate::boundary::read_guest(caller, ptr, len).map(crate::Tainted::into_unverified)
}

/// How a run ended.
#[derive(Debug)]
pub enum Outcome {
    /// The entry returned, or the guest called `proc_exit`. Normal return
    /// is exit code `0`.
    Exited(i32),
    /// A policy limit stopped the guest.
    Violation(Violation),
    /// The guest trapped for another reason (bug in the guest).
    Trap(String),
}

/// Result and measurements of one run.
#[derive(Debug)]
pub struct RunReport<T> {
    /// How the run ended.
    pub outcome: Outcome,
    /// Captured stdout, at most `stdout_limit_bytes`.
    pub stdout: Vec<u8>,
    /// Captured stderr, at most `stderr_limit_bytes`.
    pub stderr: Vec<u8>,
    /// `true` when stdout reached its limit; later writes were refused.
    pub stdout_truncated: bool,
    /// `true` when stderr reached its limit.
    pub stderr_truncated: bool,
    /// Fuel used. When the guest trapped, this is a lower bound: Wasmtime
    /// does not flush the fuel spent since the last checkpoint on a trap
    /// (wasmtime#13802).
    pub fuel_consumed: u64,
    /// Highest number of budget bytes in use (memory + tables + host charges).
    pub peak_budget_bytes: u64,
    /// Wall-clock time for instantiation and execution.
    pub elapsed: Duration,
    /// Embedder state, returned after the run.
    pub data: T,
}

impl<T> RunReport<T> {
    /// The exit code, or the violation or trap as an [`Error`].
    pub fn exit_code(&self) -> Result<i32, Error> {
        match &self.outcome {
            Outcome::Exited(code) => Ok(*code),
            Outcome::Violation(v) => Err(Error::Violation(v.clone())),
            Outcome::Trap(msg) => Err(Error::Trap(msg.clone())),
        }
    }
}

impl<T: Send + 'static> Sandbox<T> {
    /// Validates `policy` and builds the engine and linker.
    pub fn new(policy: Policy) -> Result<Self, Error> {
        policy.validate()?;
        let config = config_for(policy.max_wasm_stack_bytes, policy.compile_cache)?;
        Self::with_config(policy, config)
    }

    /// Like [`Sandbox::new`], but with Wasmtime's pooling allocator sized for
    /// `concurrent_runs` runs at once, each within `policy`'s limits.
    ///
    /// Memories, tables and stacks are reserved once, up front, and reused
    /// (zeroed) by later runs, so a run starts faster and many can share a
    /// process; see `benches/overhead.rs`. The cost is address space reserved
    /// for every slot even while idle (on 64-bit hosts, about 4 GiB plus
    /// guard pages per memory, nearly all of it never committed).
    ///
    /// A run that finds every slot in use fails with [`Error::Setup`] instead
    /// of waiting; size `concurrent_runs` to the runs you allow at once.
    pub fn new_pooled(policy: Policy, concurrent_runs: u32) -> Result<Self, Error> {
        policy.validate()?;
        if concurrent_runs == 0 {
            return Err(Error::Setup("`concurrent_runs` must be at least 1".into()));
        }
        let mut config = config_for(policy.max_wasm_stack_bytes, policy.compile_cache)?;
        let n = concurrent_runs;
        let count = |x: usize| u32::try_from(x).unwrap_or(u32::MAX);
        let mut pool = wasmtime::PoolingAllocationConfig::default();
        pool.total_core_instances(n.saturating_mul(count(policy.max_instances)))
            .total_component_instances(n)
            .total_memories(n.saturating_mul(count(policy.max_memories)))
            .total_tables(n.saturating_mul(count(policy.max_tables)))
            .total_stacks(n)
            .max_core_instances_per_component(count(policy.max_instances))
            .max_memories_per_component(count(policy.max_memories))
            .max_tables_per_component(count(policy.max_tables))
            .max_memories_per_module(count(policy.max_memories))
            .max_tables_per_module(count(policy.max_tables))
            // A memory or table cannot outgrow the budget anyway; larger
            // ones are refused by the limiter, as without the pool.
            .max_memory_size(usize::try_from(policy.memory_budget_bytes).unwrap_or(usize::MAX))
            .table_elements(usize::try_from(policy.max_table_elements).unwrap_or(usize::MAX));
        config.allocation_strategy(wasmtime::InstanceAllocationStrategy::Pooling(pool));
        let mut sandbox = Self::with_config(policy, config)?;
        sandbox.pooled = true;
        Ok(sandbox)
    }

    fn with_config(policy: Policy, config: Config) -> Result<Self, Error> {
        let engine = Engine::new(&config).map_err(setup)?;

        let mut linker = Linker::new(&engine);
        let mut provided = BTreeSet::new();
        if policy.wasi.is_some() {
            p1::add_to_linker_async(&mut linker, |s: &mut SandboxState<T>| &mut s.wasi)
                .map_err(setup)?;
            crate::disk_quota::shadow_p1(&mut linker).map_err(setup)?;
            provided.extend(wasi_p1_functions(&engine)?);
        }
        let component_linker = match policy.wasi {
            Some(_) => Some(crate::component::linker(&engine)?),
            None => None,
        };

        Ok(Self {
            engine,
            linker,
            component_linker,
            policy,
            provided,
            network_hook: None,
            shared_budget: None,
            pooled: false,
        })
    }

    /// Calls `hook` every time a WASI 0.2 component uses a socket address
    /// (bind, listen, accept, connect, send, receive), with the allowlist's
    /// decision. The address is
    /// used only if the allowlist grants it *and* `hook` returns `true`, so
    /// the hook can log every attempt and add its own limits.
    /// [`NetworkGuard`](crate::NetworkGuard) is a ready-made hook with a
    /// quota, a rate limit and a log.
    ///
    /// Has no effect unless the policy grants some network access
    /// ([`WasiPolicy::network`](crate::WasiPolicy::network)): without grants,
    /// sockets are disabled before any address is checked.
    pub fn on_network(
        &mut self,
        hook: impl Fn(&crate::NetworkEvent) -> bool + Send + Sync + 'static,
    ) -> &mut Self {
        self.network_hook = Some(std::sync::Arc::new(hook));
        self
    }

    /// Charges every run of this sandbox to `budget` as well as to its own
    /// [`HostBudget`]. Give the same budget (or clones of it) to several
    /// sandboxes to bound their runs together, as a cgroup would bound
    /// processes: N sandboxes with `memory_budget_bytes` each can then take at
    /// most `budget.limit()` between them, not N times the policy.
    ///
    /// [`Sandbox::run_isolated`] reserves the policy's whole
    /// `memory_budget_bytes` for the run, because the worker's charges cannot
    /// be seen from this process.
    pub fn share_budget(&mut self, budget: crate::SharedBudget) -> &mut Self {
        self.shared_budget = Some(budget);
        self
    }

    /// The policy this sandbox enforces.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Drives `fut` to completion on this thread's current-thread runtime.
    ///
    /// Each thread keeps its own runtime, built on first use, so concurrent
    /// blocking runs on different threads stay independent (each drives its
    /// own timer) and later runs skip the runtime's setup cost. The I/O driver
    /// is needed only for sockets, which only components with network grants
    /// can open, so there is one runtime with it and one without.
    pub(crate) fn block_on<F: std::future::Future>(&self, fut: F) -> Result<F::Output, Error> {
        use std::cell::OnceCell;
        use tokio::runtime::{Builder, Runtime};
        // A plain `Runtime` dropped at thread exit waits for its blocking
        // tasks, and a guest stopped mid-hostcall can leave one that never
        // ends, so the thread (or the whole process, for the main thread)
        // would hang. Shut down in the background instead.
        struct Rt(Option<Runtime>);
        impl Drop for Rt {
            fn drop(&mut self) {
                if let Some(rt) = self.0.take() {
                    rt.shutdown_background();
                }
            }
        }
        thread_local! {
            static TIME: OnceCell<Rt> = const { OnceCell::new() };
            static TIME_IO: OnceCell<Rt> = const { OnceCell::new() };
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Error::Setup(
                "a blocking run was called inside a Tokio runtime; use the `_async` form".into(),
            ));
        }
        let io = self
            .policy
            .wasi
            .as_ref()
            .is_some_and(|w| !w.network.is_empty());
        let slot = if io { &TIME_IO } else { &TIME };
        slot.with(|cell| {
            if cell.get().is_none() {
                let mut b = Builder::new_current_thread();
                b.enable_time();
                if io {
                    b.enable_io();
                }
                let _ = cell.set(Rt(Some(b.build().map_err(setup)?)));
            }
            let rt = cell
                .get()
                .and_then(|r| r.0.as_ref())
                .ok_or_else(|| Error::Setup("runtime not initialized".into()))?;
            Ok(rt.block_on(fut))
        })
    }

    /// The underlying engine, for precompiling or inspecting modules.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Registers a host function. The guest can import it only if the policy
    /// also lists it in `allowed_host_imports`.
    ///
    /// Host functions run outside the sandbox. Treat every argument as
    /// [`Tainted`](crate::Tainted), read guest memory with
    /// [`read_guest`](crate::read_guest), charge any memory they keep with
    /// [`SandboxState::charge`], and never block: the timeout cannot preempt a
    /// blocking host function. [`Sandbox::fuzz_host_fns`] tests them with
    /// hostile arguments.
    pub fn host_fn<Params, Args>(
        &mut self,
        module: &str,
        name: &str,
        func: impl IntoFunc<SandboxState<T>, Params, Args>,
    ) -> Result<&mut Self, Error> {
        if is_wasi_module(module) {
            return Err(Error::Setup(format!(
                "`{module}` is reserved for WASI; use another module name"
            )));
        }
        self.linker.func_wrap(module, name, func).map_err(setup)?;
        self.provided.insert((module.to_owned(), name.to_owned()));
        Ok(self)
    }

    /// Checks size, validity and imports, then compiles. Accepts binary Wasm
    /// or WAT text.
    pub fn compile(&self, bytes: &[u8]) -> Result<GuestModule, Error> {
        if bytes.len() > self.policy.max_module_bytes {
            return Err(Violation::ModuleTooLarge {
                limit: self.policy.max_module_bytes,
                actual: bytes.len(),
            }
            .into());
        }
        self.check_declared_sizes(bytes)?;
        let module =
            Module::new(&self.engine, bytes).map_err(|e| Error::InvalidModule(format!("{e:#}")))?;
        self.check_imports(&module)?;
        Ok(GuestModule { module })
    }

    /// Like [`Sandbox::compile`], but Cranelift runs in a separate worker
    /// process that is killed if it takes longer than `timeout`. Use this for
    /// modules from untrusted sources: in-process compilation cannot be
    /// interrupted.
    ///
    /// `worker` is the program to start, usually
    /// [`std::env::current_exe`]; it must call [`crate::compile_worker`] at
    /// the top of `main`. Binary Wasm only (no WAT).
    pub fn compile_isolated(
        &self,
        bytes: &[u8],
        worker: &std::path::Path,
        timeout: Duration,
    ) -> Result<GuestModule, Error> {
        if bytes.len() > self.policy.max_module_bytes {
            return Err(Violation::ModuleTooLarge {
                limit: self.policy.max_module_bytes,
                actual: bytes.len(),
            }
            .into());
        }
        self.check_declared_sizes(bytes)?;
        let artifact =
            crate::isolated::compile(worker, bytes, self.policy.max_wasm_stack_bytes, timeout)?;
        let module = crate::isolated::load(&self.engine, &artifact)?;
        self.check_imports(&module)?;
        Ok(GuestModule { module })
    }

    /// Like [`Sandbox::compile_isolated`], but compiles in `worker`, a worker
    /// process kept alive between calls. Saves starting a process per
    /// compile; see [`CompileWorker`](crate::CompileWorker) for the
    /// trade-off.
    pub fn compile_isolated_with(
        &self,
        bytes: &[u8],
        worker: &crate::CompileWorker,
        timeout: Duration,
    ) -> Result<GuestModule, Error> {
        if bytes.len() > self.policy.max_module_bytes {
            return Err(Violation::ModuleTooLarge {
                limit: self.policy.max_module_bytes,
                actual: bytes.len(),
            }
            .into());
        }
        let artifact = worker.compile(bytes, self.policy.max_wasm_stack_bytes, timeout)?;
        let module = crate::isolated::load(&self.engine, &artifact)?;
        self.check_imports(&module)?;
        Ok(GuestModule { module })
    }

    /// In a pooled sandbox, Wasmtime refuses to compile a module whose
    /// memories or tables start larger than a pool slot. Report that as the
    /// violation it would be without the pool (found at instantiation
    /// there), not as an invalid module. Text modules are not checked.
    fn check_declared_sizes(&self, bytes: &[u8]) -> Result<(), Error> {
        if !self.pooled || !bytes.starts_with(b"\0asm") {
            return Ok(());
        }
        let mut memory_bytes: u64 = 0;
        for payload in wasmparser::Parser::new(0).parse_all(bytes) {
            // Malformed modules are left to Wasmtime to report.
            let Ok(payload) = payload else { return Ok(()) };
            match payload {
                wasmparser::Payload::MemorySection(r) => {
                    for m in r.into_iter().flatten() {
                        let page = 1u64 << m.page_size_log2.unwrap_or(16);
                        memory_bytes = memory_bytes.saturating_add(m.initial.saturating_mul(page));
                    }
                }
                wasmparser::Payload::TableSection(r) => {
                    for t in r.into_iter().flatten() {
                        if t.ty.initial > self.policy.max_table_elements {
                            return Err(Violation::TableLimit {
                                limit: self.policy.max_table_elements,
                                requested: t.ty.initial,
                            }
                            .into());
                        }
                    }
                }
                _ => {}
            }
        }
        if memory_bytes > self.policy.memory_budget_bytes {
            return Err(Violation::MemoryBudget {
                limit: self.policy.memory_budget_bytes,
                used: 0,
                requested: memory_bytes,
            }
            .into());
        }
        Ok(())
    }

    fn check_imports(&self, module: &Module) -> Result<(), Violation> {
        let mut denied = Vec::new();
        for import in module.imports() {
            let (m, n) = (import.module(), import.name());
            let reason = match import.ty() {
                ExternType::Func(_) => self.func_import_denial(m, n),
                _ => Some("only function imports are allowed"),
            };
            if let Some(reason) = reason {
                denied.push(DeniedImport {
                    module: m.to_owned(),
                    name: n.to_owned(),
                    reason,
                });
            }
        }
        if denied.is_empty() {
            Ok(())
        } else {
            Err(Violation::ImportDenied(denied))
        }
    }

    fn func_import_denial(&self, module: &str, name: &str) -> Option<&'static str> {
        let key = (module.to_owned(), name.to_owned());
        if is_wasi_module(module) {
            let Some(wasi) = &self.policy.wasi else {
                return Some("WASI is disabled by policy");
            };
            if module != WASI_P1 {
                return Some("only wasi_snapshot_preview1 is supported");
            }
            if wasi.denied_functions.contains(name) {
                return Some("WASI function denied by policy");
            }
            if !self.provided.contains(&key) {
                return Some("unknown WASI function");
            }
            return None;
        }
        if !self.policy.allowed_host_imports.contains(&key) {
            return Some("not granted by policy");
        }
        if !self.provided.contains(&key) {
            return Some("granted but no host function registered");
        }
        None
    }

    /// Runs `entry` (a `() -> ()` export, usually `_start`) with `stdin`.
    ///
    /// Returns `Err` only when the run could not start (setup failure, wrong
    /// entry). Guest failures are reported in [`RunReport::outcome`].
    ///
    /// Must not be called from inside a Tokio runtime; use
    /// [`Sandbox::run_async`] there.
    pub fn run(
        &self,
        module: &GuestModule,
        entry: &str,
        stdin: &[u8],
        data: T,
    ) -> Result<RunReport<T>, Error> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Error::Setup(
                "`run` was called inside a Tokio runtime; use `run_async`".into(),
            ));
        }
        self.block_on(self.run_async(module, entry, stdin, data))?
    }

    /// Async form of [`Sandbox::run`]. Requires a Tokio runtime with the
    /// time and I/O drivers enabled (`enable_all`).
    pub async fn run_async(
        &self,
        module: &GuestModule,
        entry: &str,
        stdin: &[u8],
        data: T,
    ) -> Result<RunReport<T>, Error> {
        let policy = &self.policy;
        let stdout = MemoryOutputPipe::new(policy.stdout_limit_bytes);
        let stderr = MemoryOutputPipe::new(policy.stderr_limit_bytes);
        let wasi = self.wasi_ctx(stdin, &stdout, &stderr)?;
        let state = self.state(wasi, data);
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        let (timeout, start) = arm_store(&mut store, policy)?;

        // Guest code yields every YIELD_FUEL units, so the Tokio timeout
        // stops it as well as WASI host calls that are waiting (sleeps, polls).
        let run = execute(&self.linker, &mut store, &module.module, entry);
        let result = tokio::time::timeout(timeout, run).await;
        let elapsed = start.elapsed();

        let outcome = match result {
            Err(_elapsed) => Outcome::Violation(Violation::Timeout {
                limit_ms: policy.timeout_ms,
            }),
            Ok(Ok(())) => Outcome::Exited(0),
            Ok(Err(Failure::Entry(msg))) => return Err(Error::Entry(msg)),
            Ok(Err(Failure::Wasm(err)))
                if err
                    .downcast_ref::<wasmtime::PoolConcurrencyLimitError>()
                    .is_some() =>
            {
                // The host's capacity, not anything the guest did.
                return Err(Error::Setup(format!("{err:#}")));
            }
            Ok(Err(Failure::Wasm(err))) => {
                let s = store.data();
                classify(
                    &err,
                    s.limiter.violation.as_ref().or(s.host_violation.as_ref()),
                    policy,
                )
            }
        };

        let fuel_left = store.get_fuel().unwrap_or(0);
        let state = store.into_data();
        let stdout = stdout.contents().to_vec();
        let stderr = stderr.contents().to_vec();
        Ok(RunReport {
            outcome,
            stdout_truncated: stdout.len() >= policy.stdout_limit_bytes,
            stderr_truncated: stderr.len() >= policy.stderr_limit_bytes,
            stdout,
            stderr,
            fuel_consumed: policy.fuel.saturating_sub(fuel_left),
            peak_budget_bytes: state.limiter.budget.peak(),
            elapsed,
            data: state.data,
        })
    }

    /// Fresh store data for one run.
    pub(crate) fn state(&self, wasi: WasiP1Ctx, data: T) -> SandboxState<T> {
        let policy = &self.policy;
        let disk = match &policy.wasi {
            Some(w) => crate::disk_quota::DiskQuota::new(w.max_bytes_written, w.max_files_created),
            None => crate::disk_quota::DiskQuota::new(0, 0),
        };
        let mut limiter = Limiter::new(
            HostBudget::new(policy.memory_budget_bytes),
            policy.max_table_elements,
            policy.max_instances,
            policy.max_tables,
            policy.max_memories,
        );
        limiter.shared = self.shared_budget.clone();
        SandboxState {
            wasi,
            disk,
            limiter,
            max_hostcall_bytes: policy.max_hostcall_bytes,
            host_violation: None,
            data,
        }
    }

    pub(crate) fn wasi_ctx(
        &self,
        stdin: &[u8],
        stdout: &MemoryOutputPipe,
        stderr: &MemoryOutputPipe,
    ) -> Result<WasiP1Ctx, Error> {
        let (mut b, max_resources) = self.wasi_builder(stdin, stdout, stderr)?;
        let mut ctx = b.build_p1();
        WasiView::ctx(&mut ctx)
            .table
            .set_max_capacity(max_resources);
        Ok(ctx)
    }

    /// The WASI context builder for one run, shared by core modules and
    /// components, plus the resource-table capacity to apply.
    pub(crate) fn wasi_builder(
        &self,
        stdin: &[u8],
        stdout: &MemoryOutputPipe,
        stderr: &MemoryOutputPipe,
    ) -> Result<(WasiCtxBuilder, usize), Error> {
        let mut b = WasiCtxBuilder::new();
        b.stdin(MemoryInputPipe::new(stdin.to_vec()))
            .stdout(stdout.clone())
            .stderr(stderr.clone())
            .allow_tcp(false)
            .allow_udp(false)
            .allow_ip_name_lookup(false);

        let mut max_resources = crate::policy::MIN_WASI_RESOURCES;
        if let Some(w) = &self.policy.wasi {
            if !w.network.is_empty() {
                let grants = w
                    .network
                    .iter()
                    .map(|g| crate::network::Grant::parse(g))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(Error::Setup)?;
                b.allow_tcp(true)
                    .allow_udp(true)
                    .allow_ip_name_lookup(w.allow_name_lookup)
                    .socket_addr_check({
                        let hook = self.network_hook.clone();
                        move |addr, use_| {
                            let granted = crate::network::allowed(&grants, addr, use_);
                            let ok = match &hook {
                                Some(h) => {
                                    let event = crate::NetworkEvent::new(addr, use_, granted);
                                    h(&event) && granted
                                }
                                None => granted,
                            };
                            Box::pin(async move { ok })
                        }
                    });
            }
            b.args(&w.args)
                .envs(&w.env)
                .max_random_size(w.max_random_bytes);
            if let Some(io) = NonZeroUsize::new(w.max_io_bytes) {
                b.max_io_size(io);
            }
            for p in &w.preopens {
                let perms = if p.read_only {
                    FsPerms::ReadOnly
                } else {
                    FsPerms::ReadWrite
                };
                b.preopened_dir(&p.host_path, &p.guest_path, perms)
                    .map_err(|e| {
                        Error::Setup(format!("preopen {}: {e:#}", p.host_path.display()))
                    })?;
            }
            max_resources = w.max_resources;
        } else {
            b.max_random_size(0);
        }

        if let Some(seed) = self.policy.deterministic_seed {
            crate::deterministic::apply(&mut b, seed);
        } else if let Some(res) = self.policy.clock_resolution_ns {
            crate::clocks::apply(&mut b, res);
        }
        Ok((b, max_resources))
    }
}

/// Applies fuel, hostcall fuel and the yield interval to a fresh store.
/// Returns the wall-clock budget and the start instant.
pub(crate) fn arm_store<S: 'static>(
    store: &mut Store<S>,
    policy: &Policy,
) -> Result<(Duration, Instant), Error> {
    store.set_fuel(policy.fuel).map_err(setup)?;
    store
        .fuel_async_yield_interval(Some(YIELD_FUEL))
        .map_err(setup)?;
    store.set_hostcall_fuel(policy.max_hostcall_bytes);
    let timeout = Duration::from_millis(policy.timeout_ms);
    let start = Instant::now();
    Ok((timeout, start))
}

enum Failure {
    Entry(String),
    Wasm(wasmtime::Error),
}

async fn execute<T: Send + 'static>(
    linker: &Linker<SandboxState<T>>,
    store: &mut Store<SandboxState<T>>,
    module: &Module,
    entry: &str,
) -> Result<(), Failure> {
    let instance = linker
        .instantiate_async(store.as_context_mut(), module)
        .await
        .map_err(Failure::Wasm)?;
    let func = instance
        .get_typed_func::<(), ()>(store.as_context_mut(), entry)
        .map_err(|e| Failure::Entry(format!("`{entry}`: {e:#}")))?;
    func.call_async(store.as_context_mut(), ())
        .await
        .map_err(Failure::Wasm)
}

/// How a failed run ended. `recorded` is the first violation the limiter or a
/// host function stored, which wins over however Wasmtime wrapped the error.
pub(crate) fn classify(
    err: &wasmtime::Error,
    recorded: Option<&Violation>,
    policy: &Policy,
) -> Outcome {
    if let Some(exit) = err.downcast_ref::<I32Exit>() {
        return Outcome::Exited(exit.0);
    }
    if let Some(v) = recorded {
        return Outcome::Violation(v.clone());
    }
    if let Some(v) = err.downcast_ref::<Violation>() {
        return Outcome::Violation(v.clone());
    }
    if let Some(ResourceTableError::Full) = err.downcast_ref::<ResourceTableError>() {
        return Outcome::Violation(Violation::ResourceLimit {
            limit: policy
                .wasi
                .as_ref()
                .map_or(crate::policy::MIN_WASI_RESOURCES, |w| w.max_resources),
        });
    }
    if let Some(trap) = err.downcast_ref::<Trap>() {
        let v = match trap {
            Trap::OutOfFuel => Some(Violation::FuelExhausted { limit: policy.fuel }),
            Trap::Interrupt => Some(Violation::Timeout {
                limit_ms: policy.timeout_ms,
            }),
            Trap::StackOverflow => Some(Violation::StackOverflow),
            Trap::HostcallFuelExhausted => Some(Violation::HostcallTooLarge {
                limit: policy.max_hostcall_bytes,
                requested: None,
            }),
            _ => None,
        };
        if let Some(v) = v {
            return Outcome::Violation(v);
        }
    }
    Outcome::Trap(format!("{err:#}"))
}

/// The engine every sandbox uses. Only the stack limit varies, so a compile
/// worker given the same limit produces artifacts this engine accepts. The
/// on-disk cache changes where compiled code comes from, not what it is.
pub(crate) fn engine_for(max_wasm_stack_bytes: usize, cache: bool) -> Result<Engine, Error> {
    Engine::new(&config_for(max_wasm_stack_bytes, cache)?).map_err(setup)
}

/// The configuration behind [`engine_for`]. The allocation strategy may be
/// changed on top of it: compiled artifacts do not depend on it.
fn config_for(max_wasm_stack_bytes: usize, cache: bool) -> Result<Config, Error> {
    let mut config = Config::new();
    config
        .consume_fuel(true)
        .max_wasm_stack(max_wasm_stack_bytes)
        .async_stack_size(max_wasm_stack_bytes + HOST_STACK_HEADROOM);
    // Wasm threads / shared memories are not compiled in: Wasmtime's
    // `threads` cargo feature is off, so such modules fail validation.
    #[cfg(feature = "cache")]
    if cache {
        let c = wasmtime::Cache::from_file(None)
            .map_err(|e| Error::Setup(format!("compile cache: {e:#}")))?;
        config.cache(Some(c));
    }
    // Without the feature, `Policy::validate` already refused `compile_cache`.
    #[cfg(not(feature = "cache"))]
    let _ = cache;
    Ok(config)
}

/// Names of every function WASI p1 provides, read from a scratch linker.
fn wasi_p1_functions(engine: &Engine) -> Result<Vec<(String, String)>, Error> {
    let mut linker: Linker<WasiP1Ctx> = Linker::new(engine);
    p1::add_to_linker_async(&mut linker, |c| c).map_err(setup)?;
    let mut store = Store::new(engine, WasiCtxBuilder::new().build_p1());
    Ok(linker
        .iter(&mut store)
        .map(|(m, n, _)| (m.to_owned(), n.to_owned()))
        .collect())
}

fn setup(e: impl std::fmt::Display) -> Error {
    Error::Setup(e.to_string())
}
