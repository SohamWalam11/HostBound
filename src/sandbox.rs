//! The Wasmtime adapter: turns a [`Policy`] into engine, linker and store
//! settings, checks modules before they run, and classifies how runs end.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use wasmtime::component::ResourceTableError;
use wasmtime::{
    AsContext, AsContextMut, CallHook, Caller, Config, Engine, ExternType,
    InstanceAllocationStrategy, InstancePre, IntoFunc, Linker, Module, PoolingAllocationConfig,
    Store, Trap,
};
use wasmtime_wasi::p1::{self, WasiP1Ctx};
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::{FsPerms, I32Exit, WasiCtxBuilder, WasiView};

use crate::budget::{HostBudget, Limiter};
use crate::error::{DeniedImport, Error, Violation};
use crate::policy::{Compiler, CpuLimit, Policy, WASM_PAGE, is_wasi_module};

/// Fuel a guest burns between yields to the Tokio runtime. Each yield lets
/// `tokio::time::timeout` check the wall-clock deadline, so this bounds how
/// long guest code runs past it: about 100k instructions, well under 1 ms.
/// Yielding reuses the fuel check compiled into the guest, so unlike epoch
/// interruption it adds no code to loops.
const YIELD_FUEL: u64 = 100_000;

/// How often the epoch advances under [`CpuLimit::Epoch`]. Guest code yields
/// to the Tokio timeout at each tick, so this bounds how far a guest runs past
/// its deadline.
const EPOCH_TICK: Duration = Duration::from_millis(1);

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
    /// Pooling-allocator engine for core modules ([`Policy::instance_pool`]).
    pool: Option<Pool<T>>,
    /// Set by [`Sandbox::host_fn`]: the pool's linker has no custom host
    /// functions, so later compiles use the per-run engine.
    has_host_fns: bool,
    pub(crate) shared_budget: Option<crate::SharedBudget>,
}

/// A second engine, identical to the sandbox's except that it allocates
/// instances, memories, tables and async stacks from a pool.
struct Pool<T: 'static> {
    engine: Engine,
    linker: Linker<SandboxState<T>>,
    /// One permit per pool slot, so a run waits for a slot instead of failing.
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    /// Largest linear memory a slot holds, in bytes.
    max_memory: u64,
    max_tables: u32,
    max_memories: u32,
    max_table_elements: u64,
}

/// A module that passed size, validity and import checks for one sandbox.
///
/// Only [`Sandbox::compile`] creates this type, so a module cannot reach
/// [`Sandbox::run`] without being checked.
#[derive(Clone)]
pub struct GuestModule {
    module: Module,
    /// The module linked once against the compiling sandbox's linker
    /// (`InstancePre<SandboxState<T>>`), so runs skip resolving imports.
    pre: Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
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

    /// Adds `fuel` to the host-call fuel this run owes.
    pub(crate) fn charge_host_fuel(&mut self, fuel: u64) {
        self.limiter.host_fuel = self.limiter.host_fuel.saturating_add(fuel);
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
        let spec = CodeSpec::of(&policy);
        let engine = engine_for(spec, policy.compile_cache)?;

        let linker = core_linker(&engine, &policy)?;
        let mut provided = BTreeSet::new();
        if policy.wasi.is_some() {
            provided.extend(wasi_p1_functions(&engine)?);
        }
        let component_linker = match policy.wasi {
            Some(_) => Some(crate::component::linker(&engine)?),
            None => None,
        };
        let pool = match policy.instance_pool {
            0 => None,
            n => Some(Pool::new(&policy, spec, n)?),
        };
        if spec.epoch {
            let engines: Vec<_> = std::iter::once(engine.weak())
                .chain(pool.as_ref().map(|p| p.engine.weak()))
                .collect();
            start_epoch_ticker(engines)?;
        }

        Ok(Self {
            engine,
            linker,
            component_linker,
            policy,
            provided,
            network_hook: None,
            pool,
            has_host_fns: false,
            shared_budget: None,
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
        self.has_host_fns = true;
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
        let module = match self.pool_for(bytes).map(|p| Module::new(&p.engine, bytes)) {
            Some(Ok(m)) => m,
            // Not admitted by the pool (or no pool): compile as always.
            _ => Module::new(&self.engine, bytes)
                .map_err(|e| Error::InvalidModule(format!("{e:#}")))?,
        };
        self.check_imports(&module)?;
        Ok(self.guest(module))
    }

    /// The pool to compile `bytes` with, if any. A module whose declared
    /// memories or tables a slot cannot hold goes to the per-run engine
    /// directly, where the limiter reports it at run time as it always has.
    fn pool_for(&self, bytes: &[u8]) -> Option<&Pool<T>> {
        let pool = self.pool.as_ref().filter(|_| !self.has_host_fns)?;
        pool.admits(bytes).then_some(pool)
    }

    /// Loads a worker's artifact into the pool's engine when the pool admits
    /// the module, otherwise into the per-run engine.
    fn load_artifact(&self, bytes: &[u8], artifact: &[u8]) -> Result<Module, Error> {
        if let Some(pool) = self.pool_for(bytes)
            && let Ok(m) = crate::isolated::load(&pool.engine, artifact)
        {
            return Ok(m);
        }
        crate::isolated::load(&self.engine, artifact)
    }

    /// Wraps a checked module, linking it once so runs skip import resolution.
    fn guest(&self, module: Module) -> GuestModule {
        let linker = match &self.pool {
            Some(p) if Engine::same(module.engine(), &p.engine) => &p.linker,
            _ => &self.linker,
        };
        let pre = linker
            .instantiate_pre(&module)
            .ok()
            .map(|pre| std::sync::Arc::new(pre) as std::sync::Arc<dyn std::any::Any + Send + Sync>);
        GuestModule { module, pre }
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
        let artifact =
            crate::isolated::compile(worker, bytes, CodeSpec::of(&self.policy), timeout)?;
        let module = self.load_artifact(bytes, &artifact)?;
        self.check_imports(&module)?;
        Ok(self.guest(module))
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
        let artifact = worker.compile(bytes, CodeSpec::of(&self.policy), timeout)?;
        let module = self.load_artifact(bytes, &artifact)?;
        self.check_imports(&module)?;
        Ok(self.guest(module))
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
        // A module compiled into the pool runs in a pool slot; wait for one
        // before the clock starts, so waiting never counts against the guest.
        let pooled = self
            .pool
            .as_ref()
            .filter(|p| Engine::same(module.module.engine(), &p.engine));
        let _slot = match pooled {
            Some(p) => Some(
                p.slots
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|e| Error::Setup(format!("instance pool: {e}")))?,
            ),
            None => None,
        };
        let (engine, linker) = match pooled {
            Some(p) => (&p.engine, &p.linker),
            None => (&self.engine, &self.linker),
        };
        let stdout = MemoryOutputPipe::new(policy.stdout_limit_bytes);
        let stderr = MemoryOutputPipe::new(policy.stderr_limit_bytes);
        let wasi = self.wasi_ctx(stdin, &stdout, &stderr)?;
        let state = self.state(wasi, data);
        let mut store = Store::new(engine, state);
        store.limiter(|s| &mut s.limiter);
        let (timeout, start) = arm_store(&mut store, policy, |s| &mut s.limiter)?;

        // Guest code yields every YIELD_FUEL units (or every epoch tick), so
        // the Tokio timeout stops it as well as WASI host calls that are
        // waiting (sleeps, polls).
        let pre = module
            .pre
            .as_ref()
            .and_then(|p| p.downcast_ref::<InstancePre<SandboxState<T>>>())
            .filter(|p| Engine::same(p.module().engine(), engine));
        let run = execute(linker, pre, &mut store, &module.module, entry);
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

        let fuel_consumed = fuel_used(&store, policy, store.data().limiter.host_fuel);
        let state = store.into_data();
        let stdout = stdout.contents().to_vec();
        let stderr = stderr.contents().to_vec();
        Ok(RunReport {
            outcome,
            stdout_truncated: stdout.len() >= policy.stdout_limit_bytes,
            stderr_truncated: stderr.len() >= policy.stderr_limit_bytes,
            stdout,
            stderr,
            fuel_consumed,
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
    limiter: fn(&mut S) -> &mut Limiter,
) -> Result<(Duration, Instant), Error> {
    match policy.cpu_limit {
        CpuLimit::Fuel => {
            store.set_fuel(policy.fuel).map_err(setup)?;
            store
                .fuel_async_yield_interval(Some(YIELD_FUEL))
                .map_err(setup)?;
        }
        CpuLimit::Epoch => {
            // Yield at every tick and keep going; the Tokio timeout decides
            // when the guest stops.
            store.set_epoch_deadline(1);
            store.epoch_deadline_async_yield_and_update(1);
        }
    }
    store.set_hostcall_fuel(policy.max_hostcall_bytes);
    let timeout = Duration::from_millis(policy.timeout_ms);
    let start = Instant::now();
    // A guest that spends its time in host calls burns little fuel per call,
    // so it can make thousands of them between fuel yields: a loop of
    // `fd_write` to a full stdout ran a second past its deadline. Refusing
    // every host call after the deadline bounds that by one call.
    let (deadline, limit_ms) = (start + timeout, policy.timeout_ms);
    // Policy::host_call_fuel, under CpuLimit::Fuel: a debt kept beside the
    // store's fuel, which a call hook cannot change. The run stops once the
    // two together exceed the policy's fuel.
    let host_call_fuel = match policy.cpu_limit {
        CpuLimit::Fuel => policy.host_call_fuel,
        CpuLimit::Epoch => 0,
    };
    let fuel = policy.fuel;
    store.call_hook(move |mut s, hook| {
        if !matches!(hook, CallHook::CallingHost) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Violation::Timeout { limit_ms }.into());
        }
        if host_call_fuel > 0 {
            let used = fuel.saturating_sub(s.as_context().get_fuel()?);
            let debt = &mut limiter(s.data_mut()).host_fuel;
            *debt = debt.saturating_add(host_call_fuel);
            if used.saturating_add(*debt) > fuel {
                return Err(Trap::OutOfFuel.into());
            }
        }
        Ok(())
    });
    Ok((timeout, start))
}

enum Failure {
    Entry(String),
    Wasm(wasmtime::Error),
}

/// Fuel a run used, including `host_fuel` charged for host calls, at most
/// the policy's fuel: `0` under [`CpuLimit::Epoch`], which counts none.
pub(crate) fn fuel_used<S>(store: &Store<S>, policy: &Policy, host_fuel: u64) -> u64 {
    match policy.cpu_limit {
        CpuLimit::Fuel => policy
            .fuel
            .saturating_sub(store.get_fuel().unwrap_or(0))
            .saturating_add(host_fuel)
            .min(policy.fuel),
        CpuLimit::Epoch => 0,
    }
}

async fn execute<T: Send + 'static>(
    linker: &Linker<SandboxState<T>>,
    pre: Option<&InstancePre<SandboxState<T>>>,
    store: &mut Store<SandboxState<T>>,
    module: &Module,
    entry: &str,
) -> Result<(), Failure> {
    let instance = match pre {
        Some(pre) => pre.instantiate_async(store.as_context_mut()).await,
        None => {
            linker
                .instantiate_async(store.as_context_mut(), module)
                .await
        }
    }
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

/// The engine settings that change compiled code. A compile worker given the
/// same spec produces artifacts the sandbox's engines accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CodeSpec {
    /// The guest's stack limit in bytes.
    pub(crate) stack: usize,
    /// Epoch interruption instead of fuel ([`CpuLimit::Epoch`]).
    pub(crate) epoch: bool,
    /// Winch instead of Cranelift ([`Compiler::Winch`]).
    pub(crate) winch: bool,
    /// Wasmtime's determinism settings ([`Policy::deterministic_seed`]).
    pub(crate) deterministic: bool,
}

impl CodeSpec {
    pub(crate) fn of(policy: &Policy) -> Self {
        Self {
            stack: policy.max_wasm_stack_bytes,
            epoch: policy.cpu_limit == CpuLimit::Epoch,
            winch: policy.compiler == Compiler::Winch,
            deterministic: policy.deterministic_seed.is_some(),
        }
    }

    /// `<stack>[,epoch][,winch][,deterministic]`. A bare number is the
    /// default spec, which is also what workers built before these options
    /// understood.
    pub(crate) fn to_env(self) -> String {
        let mut s = self.stack.to_string();
        if self.epoch {
            s.push_str(",epoch");
        }
        if self.winch {
            s.push_str(",winch");
        }
        if self.deterministic {
            s.push_str(",deterministic");
        }
        s
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        let mut parts = s.split(',');
        let mut spec = Self {
            stack: parts.next()?.parse().ok()?,
            epoch: false,
            winch: false,
            deterministic: false,
        };
        for p in parts {
            match p {
                "epoch" => spec.epoch = true,
                "winch" => spec.winch = true,
                "deterministic" => spec.deterministic = true,
                _ => return None,
            }
        }
        Some(spec)
    }
}

/// The engine every sandbox uses. Only [`CodeSpec`] varies, so a compile
/// worker given the same spec produces artifacts this engine accepts. The
/// on-disk cache changes where compiled code comes from, not what it is.
pub(crate) fn engine_for(spec: CodeSpec, cache: bool) -> Result<Engine, Error> {
    Engine::new(&config_for(spec, cache)?).map_err(setup)
}

/// Identifies the code a policy's guests run as: 16 hex digits that change
/// with the Wasmtime version, the compiler and its settings (including the
/// determinism settings of [`Policy::deterministic_seed`]) and the target.
/// Receipts and recorded traces store it, so a different result can be
/// traced to a different engine.
pub fn engine_fingerprint(policy: &Policy) -> Result<String, Error> {
    use std::hash::{Hash, Hasher};
    /// FNV-1a: unlike `DefaultHasher`, the same on every Rust version.
    struct Fnv(u64);
    impl Hasher for Fnv {
        fn write(&mut self, bytes: &[u8]) {
            for b in bytes {
                self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
            }
        }
        fn finish(&self) -> u64 {
            self.0
        }
    }
    let engine = engine_for(CodeSpec::of(policy), false)?;
    let mut h = Fnv(0xcbf2_9ce4_8422_2325);
    engine.precompile_compatibility_hash().hash(&mut h);
    Ok(format!("{:016x}", h.finish()))
}

/// The configuration behind [`engine_for`]. The allocation strategy may be
/// changed on top of it: compiled artifacts do not depend on it.
fn config_for(spec: CodeSpec, cache: bool) -> Result<Config, Error> {
    let mut config = Config::new();
    config
        .consume_fuel(!spec.epoch)
        .epoch_interruption(spec.epoch)
        .max_wasm_stack(spec.stack)
        .async_stack_size(spec.stack + HOST_STACK_HEADROOM);
    if spec.deterministic {
        // The settings Wasmtime's determinism guide asks for: NaN bit
        // patterns and relaxed SIMD results the same on every CPU, and
        // copy-on-write memory initialization off, which otherwise makes
        // instantiation use different fuel on different hosts. Clocks and
        // randomness come from the seed; memory growth is decided by the
        // budget's limiter, not by the host.
        config
            .cranelift_nan_canonicalization(true)
            .relaxed_simd_deterministic(true)
            .memory_init_cow(false);
    }
    if spec.winch {
        #[cfg(feature = "winch")]
        config.strategy(wasmtime::Strategy::Winch);
        #[cfg(not(feature = "winch"))]
        return Err(Error::Setup(
            "Winch needs hostbound built with the `winch` feature".into(),
        ));
    }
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

/// The core-module linker: WASI p1 (async) when the policy enables it.
fn core_linker<T: Send + 'static>(
    engine: &Engine,
    policy: &Policy,
) -> Result<Linker<SandboxState<T>>, Error> {
    let mut linker = Linker::new(engine);
    if policy.wasi.is_some() {
        p1::add_to_linker_async(&mut linker, |s: &mut SandboxState<T>| &mut s.wasi)
            .map_err(setup)?;
        crate::disk_quota::shadow_p1(&mut linker).map_err(setup)?;
        if policy.host_call_fuel > 0 && policy.cpu_limit == CpuLimit::Fuel {
            crate::disk_quota::charge_poll_p1(&mut linker, policy.host_call_fuel).map_err(setup)?;
        }
    }
    Ok(linker)
}

impl<T: Send + 'static> Pool<T> {
    /// A pooling engine with `slots` concurrent runs, sized from the policy so
    /// that the policy's own limits always bind first: a slot's memory is the
    /// byte budget rounded up to a page, and its table and per-module counts are
    /// the policy's.
    fn new(policy: &Policy, spec: CodeSpec, slots: u32) -> Result<Self, Error> {
        let max_memory = policy.memory_budget_bytes.div_ceil(WASM_PAGE) * WASM_PAGE;
        let max_memories = u32::try_from(policy.max_memories).unwrap_or(u32::MAX);
        let max_tables = u32::try_from(policy.max_tables).unwrap_or(u32::MAX);
        let mut cfg = PoolingAllocationConfig::new();
        cfg.total_core_instances(slots)
            .total_stacks(slots)
            .total_memories(slots.saturating_mul(max_memories))
            .total_tables(slots.saturating_mul(max_tables))
            .max_memories_per_module(max_memories)
            .max_tables_per_module(max_tables)
            .max_memory_size(usize::try_from(max_memory).map_err(setup)?)
            .table_elements(usize::try_from(policy.max_table_elements).map_err(setup)?)
            // Keep each stack's pages mapped between runs instead of handing
            // them back to the OS; that is where the per-run cost goes.
            .async_stack_keep_resident(spec.stack + HOST_STACK_HEADROOM);
        let mut config = config_for(spec, policy.compile_cache)?;
        config.allocation_strategy(InstanceAllocationStrategy::Pooling(cfg));
        let engine =
            Engine::new(&config).map_err(|e| Error::Setup(format!("instance pool: {e:#}")))?;
        let linker = core_linker(&engine, policy)?;
        Ok(Self {
            engine,
            linker,
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(slots as usize)),
            max_memory,
            max_tables,
            max_memories,
            max_table_elements: policy.max_table_elements,
        })
    }

    /// Whether a slot can hold the memories and tables `bytes` declares.
    /// WAT text and anything unreadable are tried in the pool as they are;
    /// Wasmtime's own check then decides.
    fn admits(&self, bytes: &[u8]) -> bool {
        if !bytes.starts_with(b"\0asm") {
            return true;
        }
        let (mut memories, mut tables) = (0u32, 0u32);
        for payload in wasmparser::Parser::new(0).parse_all(bytes) {
            match payload {
                Ok(wasmparser::Payload::MemorySection(r)) => {
                    for m in r {
                        let Ok(m) = m else { return true };
                        memories += 1;
                        if m.memory64
                            || m.shared
                            || m.initial.saturating_mul(WASM_PAGE) > self.max_memory
                        {
                            return false;
                        }
                    }
                }
                Ok(wasmparser::Payload::TableSection(r)) => {
                    for t in r {
                        let Ok(t) = t else { return true };
                        tables += 1;
                        if t.ty.table64 || t.ty.initial > self.max_table_elements {
                            return false;
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => return true,
            }
        }
        memories <= self.max_memories && tables <= self.max_tables
    }
}

/// Advances the epoch of every live engine in `engines` once per
/// millisecond, so a guest under [`CpuLimit::Epoch`] yields to the Tokio
/// timeout at least that often. The thread holds no engine alive and ends
/// when all of them are gone.
fn start_epoch_ticker(engines: Vec<wasmtime::EngineWeak>) -> Result<(), Error> {
    std::thread::Builder::new()
        .name("hostbound-epoch".into())
        .spawn(move || {
            loop {
                std::thread::sleep(EPOCH_TICK);
                let mut live = false;
                for e in engines.iter().filter_map(wasmtime::EngineWeak::upgrade) {
                    e.increment_epoch();
                    live = true;
                }
                if !live {
                    return;
                }
            }
        })
        .map(|_| ())
        .map_err(|e| Error::Setup(format!("epoch thread: {e}")))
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
