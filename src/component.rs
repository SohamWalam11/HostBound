//! WASI 0.2 components (`wasi:cli/command`), under the same policy as core
//! modules: fuel, timeout, shared byte budget, hostcall fuel, handle limits,
//! deterministic mode and the network allowlist.
//!
//! Components get WASI only. Custom host functions are available to core
//! modules ([`Sandbox::host_fn`]); for components they would need WIT
//! bindings and are not supported yet.

use std::any::Any;
use std::sync::Arc;
use std::time::Instant;

use wasmtime::Store;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime_wasi::p2::bindings::{Command, CommandPre};
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::budget::{HostBudget, Limiter};
use crate::error::{DeniedImport, Error, Violation};
use crate::sandbox::{Outcome, RunReport, Sandbox, arm_store, classify, fuel_used};

/// Core instances, tables and memories a component may create at least. A
/// component is made of several core instances (adapters, shims), so the
/// per-module defaults of 1 would refuse ordinary components; the byte
/// budget still bounds what they can allocate.
const COMPONENT_MIN_ITEMS: usize = 32;

/// A component that passed size, validity and import checks for one sandbox.
/// Only [`Sandbox::compile_component`] creates it.
#[derive(Clone)]
pub struct GuestComponent {
    component: Component,
    /// The component already linked against the compiling sandbox's WASI
    /// linker (a `CommandPre<ComponentState<T>>`), so a run only instantiates.
    /// Type-erased because `GuestComponent` is not generic over `T`.
    pre: Arc<dyn Any + Send + Sync>,
}

impl GuestComponent {
    /// The compiled Wasmtime component.
    pub fn component(&self) -> &Component {
        &self.component
    }
}

/// Store data for one component run.
pub struct ComponentState<T> {
    ctx: WasiCtx,
    table: ResourceTable,
    limiter: Limiter,
    data: T,
}

impl<T: Send> WasiView for ComponentState<T> {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.ctx,
            table: &mut self.table,
        }
    }
}

pub(crate) fn linker<T: Send + 'static>(
    engine: &wasmtime::Engine,
) -> Result<Linker<ComponentState<T>>, Error> {
    let mut linker = Linker::new(engine);
    wasmtime_wasi::p2::add_to_linker_async(&mut linker)
        .map_err(|e| Error::Setup(format!("{e:#}")))?;
    Ok(linker)
}

impl<T: Send + 'static> Sandbox<T> {
    /// Checks size, validity and imports of a WASI 0.2 component, then
    /// compiles it.
    ///
    /// A component may import only WASI 0.2 interfaces. `wasi:sockets` is
    /// always linkable, because toolchains such as componentize-py import the
    /// whole `wasi:cli/command` world. Network access is enforced at run
    /// time: without [`WasiPolicy::network`](crate::WasiPolicy::network)
    /// grants, TCP, UDP and name lookup are disabled and no address is allowed.
    pub fn compile_component(&self, bytes: &[u8]) -> Result<GuestComponent, Error> {
        if bytes.len() > self.policy.max_module_bytes {
            return Err(Violation::ModuleTooLarge {
                limit: self.policy.max_module_bytes,
                actual: bytes.len(),
            }
            .into());
        }
        let component = Component::new(&self.engine, bytes)
            .map_err(|e| Error::InvalidModule(format!("{e:#}")))?;

        let ty = component.component_type();
        let names: Vec<String> = ty
            .imports(&self.engine)
            .map(|(n, _)| n.to_owned())
            .collect();
        let deny = |name: &str, reason: &'static str| DeniedImport {
            module: name.to_owned(),
            name: String::new(),
            reason,
        };
        let Some(linker) = &self.component_linker else {
            let denied: Vec<_> = names
                .iter()
                .map(|n| deny(n, "WASI is disabled by policy"))
                .collect();
            return if denied.is_empty() {
                Err(Error::Setup(
                    "components need WASI (wasi:cli/run); enable it in the policy".into(),
                ))
            } else {
                Err(Violation::ImportDenied(denied).into())
            };
        };
        let pre = match linker.instantiate_pre(&component) {
            Ok(pre) => pre,
            Err(e) => {
                let first = format!("{e:#}");
                let first = first.lines().next().unwrap_or("").to_owned();
                return Err(Violation::ImportDenied(vec![deny(
                    &first,
                    "not provided by WASI 0.2",
                )])
                .into());
            }
        };
        let pre = CommandPre::new(pre).map_err(|e| {
            Error::Setup(format!("component does not export `wasi:cli/run`: {e:#}"))
        })?;
        Ok(GuestComponent {
            component,
            pre: Arc::new(pre),
        })
    }

    /// Runs a component's `wasi:cli/run` with `stdin`. A `run` that returns
    /// an error is exit code 1. Errors and outcomes as in [`Sandbox::run`].
    pub fn run_component(
        &self,
        component: &GuestComponent,
        stdin: &[u8],
        data: T,
    ) -> Result<RunReport<T>, Error> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Error::Setup(
                "`run_component` was called inside a Tokio runtime; use `run_component_async`"
                    .into(),
            ));
        }
        self.block_on(self.run_component_async(component, stdin, data))?
    }

    /// Async form of [`Sandbox::run_component`]. Requires a Tokio runtime
    /// with the time and I/O drivers enabled (`enable_all`).
    pub async fn run_component_async(
        &self,
        component: &GuestComponent,
        stdin: &[u8],
        data: T,
    ) -> Result<RunReport<T>, Error> {
        let Some(linker) = &self.component_linker else {
            return Err(Error::Setup(
                "components need WASI enabled in the policy".into(),
            ));
        };
        let policy = &self.policy;
        let stdout = MemoryOutputPipe::new(policy.stdout_limit_bytes);
        let stderr = MemoryOutputPipe::new(policy.stderr_limit_bytes);
        let (mut builder, max_resources) = self.wasi_builder(stdin, &stdout, &stderr)?;
        let mut table = ResourceTable::new();
        table.set_max_capacity(max_resources);
        let mut limiter = Limiter::new(
            HostBudget::new(policy.memory_budget_bytes),
            policy.max_table_elements,
            policy.max_instances.max(COMPONENT_MIN_ITEMS),
            policy.max_tables.max(COMPONENT_MIN_ITEMS),
            policy.max_memories.max(COMPONENT_MIN_ITEMS),
        );
        limiter.shared = self.shared_budget.clone();
        let state = ComponentState {
            ctx: builder.build(),
            table,
            limiter,
            data,
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        store.set_max_component_handles(max_resources);
        let (timeout, start) = arm_store(&mut store, policy, |s| &mut s.limiter)?;

        let run = async {
            // The pre-linked form exists for components this sandbox (same
            // engine and `T`) compiled; anything else links here.
            let command = match component
                .pre
                .downcast_ref::<CommandPre<ComponentState<T>>>()
            {
                Some(pre) if wasmtime::Engine::same(pre.engine(), &self.engine) => {
                    pre.instantiate_async(&mut store).await?
                }
                _ => Command::instantiate_async(&mut store, &component.component, linker).await?,
            };
            command.wasi_cli_run().call_run(&mut store).await
        };
        let result = tokio::time::timeout(timeout, run).await;
        let elapsed = start.elapsed();
        let outcome = match result {
            Err(_elapsed) => Outcome::Violation(Violation::Timeout {
                limit_ms: policy.timeout_ms,
            }),
            Ok(Ok(Ok(()))) => Outcome::Exited(0),
            Ok(Ok(Err(()))) => Outcome::Exited(1),
            Ok(Err(err)) => classify(&err, store.data().limiter.violation.as_ref(), policy),
        };
        report(store, outcome, stdout, stderr, policy, start, elapsed)
    }
}

fn report<T>(
    store: Store<ComponentState<T>>,
    outcome: Outcome,
    stdout: MemoryOutputPipe,
    stderr: MemoryOutputPipe,
    policy: &crate::Policy,
    _start: Instant,
    elapsed: std::time::Duration,
) -> Result<RunReport<T>, Error> {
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
