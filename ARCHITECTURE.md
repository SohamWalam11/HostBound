# Architecture

## Modules

| File | Owns |
|---|---|
| `src/policy.rs` | `Policy`, `WasiPolicy`, `Preopen`: plain data, strict defaults, `validate()` returning every problem at once. No Wasmtime types. |
| `src/budget.rs` | `HostBudget` (byte quota) and `Limiter` (Wasmtime `ResourceLimiter` that charges the quota). |
| `src/sandbox.rs` | The Wasmtime adapter: engine and linker setup, import checks, store setup per run, timeout, outcome classification. |
| `src/error.rs` | `Violation`, `ViolationKind`, `Error`, `PolicyError`. |
| `src/hostile.rs` | The audit suite: guests, expectations, `audit_with` (any embedder), `audit` (this crate). |

The policy and the audit format do not depend on Wasmtime. Only
`sandbox.rs` and `budget.rs` do. A second runtime adapter would replace those
two files; the policy, violations and hostile suite would stay as they are.
No adapter trait exists yet, because there is only one runtime. A trait
with a single implementation would be speculative.

## Life of a run

```
Sandbox::new(policy)
  ├─ policy.validate()                       every field, all errors
  ├─ Engine: consume_fuel, max_wasm_stack, async stack
  ├─ Linker: WASI p1 (async) if policy.wasi is set
  └─ provided = names of every WASI p1 function (read from a scratch linker)

sandbox.host_fn(module, name, f)             linker.func_wrap + provided.insert

sandbox.compile(bytes) -> GuestModule
  ├─ len > max_module_bytes        -> ModuleTooLarge      (before compiling)
  ├─ Module::new                   -> InvalidModule
  └─ every import:
       non-function                -> denied
       WASI, but policy.wasi None  -> denied
       wasi_unstable               -> denied
       WASI in denied_functions    -> denied
       WASI name not provided      -> denied
       other, not granted          -> denied
       other, granted, not registered -> denied
     any denied                    -> ImportDenied(all of them)

sandbox.run(module, entry, stdin, data)
  └─ new current-thread Tokio runtime, block_on(run_async)

run_async
  ├─ WasiP1Ctx: stdin pipe, capped stdout/stderr pipes, args, env, preopens,
  │   TCP/UDP/lookup off, max_random_size, max_io_size,
  │   resource table capacity = wasi.max_resources
  ├─ Store: limiter = Limiter(budget), set_fuel, set_hostcall_fuel
  ├─ fuel_async_yield_interval(100k): guest code yields to Tokio
  ├─ tokio::time::timeout(timeout, instantiate_async + call_async)
  └─ classify:
       I32Exit                    -> Exited(code)
       violation recorded by limiter or host fn -> Violation
       ResourceTableError::Full   -> ResourceLimit
       Trap::OutOfFuel            -> FuelExhausted
       Trap::Interrupt or Tokio timeout -> Timeout
       Trap::StackOverflow        -> StackOverflow
       Trap::HostcallFuelExhausted -> HostcallTooLarge
       anything else              -> Trap(message)
```

## Decisions

**Async inside, sync API outside.** Fuel stops guest code only.
A WASI call that waits (a `poll_oneoff` sleep, a blocking read) holds the
thread until it returns, and Wasmtime's maintainers leave that to the
embedder. Running WASI through `add_to_linker_async` makes those waits
futures, so `tokio::time::timeout` can drop them. Guest code yields every
100k fuel units (`fuel_async_yield_interval`), so the timeout gets polled
while guest code runs. The yield reuses the fuel check already compiled into
the guest; epoch interruption would add a second check to every loop. The `hostile`
guest `sleep-forever` checks this: a plain sync embedder is stuck for the
full hour.

**One Tokio runtime per `run`.** A shared current-thread runtime driven by
`block_on` from several threads at once does not reliably drive its timer
for all of them, which would delay timeouts. Building a current-thread
runtime costs a little time per run, and it makes `Sandbox` `Sync` with no
locking. `run_async` reuses the caller's runtime.

**One byte budget, not separate limits.** Wasmtime's `StoreLimits` caps
each linear memory on its own and knows nothing about host allocations.
Configuring per-kind caps makes the true worst case their sum, which is easy
to get wrong. One budget makes the bound a single number that covers memory
growth, tables, and whatever host functions charge.

**Violations are recorded, then classified.** The limiter and
`SandboxState::charge` store the first violation in the store's state as
well as returning it as an error. Wasmtime may wrap or replace that error
on the way out, so classification reads the recorded value first. An exit
(`I32Exit`) is checked before that. A host function that turns a failed
charge into an errno, and lets the guest exit cleanly, therefore reports an
exit, not a violation.

**Imports are decided before instantiation.** Every import is checked
against the policy and the set of provided functions, and every denial is
reported, not just the first. Wasmtime would also refuse unknown imports at
instantiation. Checking earlier gives:
- structured reasons
- a distinction between "granted but not registered" and "registered but
  not granted"
- a guarantee that no guest code (start functions included) runs for a
  rejected module

**Optional speed modes keep the default's outcomes.** `instance_pool` adds a
second engine with Wasmtime's pooling allocator; the per-run engine stays.
A slot is sized from the policy (memory = byte budget rounded up to a page,
table and per-module counts from the policy), so the limiter always refuses
first and reports the same violation. A module whose declared memories or
tables a slot cannot hold is compiled on the per-run engine, where the
limiter reports it at run time as before. Pool slots are a semaphore: a run
waits for a slot before its timeout starts instead of failing. The pool's
linker has no custom host functions, so a sandbox that registers one
compiles on the per-run engine from then on. `CpuLimit::Epoch` swaps fuel
for epoch interruption, ticked every 1 ms by one thread per sandbox; guest
code yields at each tick so the same Tokio timeout stops it. Compile workers
receive the stack limit, CPU limit and compiler (`CodeSpec`), the settings
that change compiled code.

**`GuestModule` newtype.** It is the only compile-time guarantee the crate
makes: modules reach `run` only through `compile`. It also carries the
module's `InstancePre`, linked once against the compiling sandbox, so runs
skip resolving imports. A module run by another sandbox is linked per run.

**No Wasm threads.** Wasmtime's `threads` feature is not enabled, so shared
memories cannot be created. Shared memories outlive a store, so a per-store
budget could not account for them.

## Adding a hostile guest

1. Add a `HostileGuest` to `GUESTS` in `src/hostile.rs`. Give it:
   - a stable `id`
   - a one-line `threat`, citing an advisory if there is one
   - the narrowest `contained` list that is still correct for *any* safe
     embedder
2. Prefer a guest that reports the result itself through `proc_exit`:
   `1` if the attack worked, `0` if it was refused. Then the audit does not
   depend on how the embedder words its errors.
3. `cargo test --test audit` must still pass. Run
   `cargo run --release --example audit_baseline` and note in the PR whether
   the typical baseline embedder contains the new guest.
