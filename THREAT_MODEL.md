# Threat model

`hostbound` runs WebAssembly modules that you do not trust inside a host
process that you do. This document states what that protects against, what
does the protecting, and what it does not cover.

## Trust boundaries

| Component | Trusted? | Notes |
|---|---|---|
| Guest module bytes | **No** | Assumed written by an attacker. |
| Guest stdin | Yes | You choose it. |
| `Policy` | Yes | Written by you. It is validated for mistakes, not for malice. |
| Host functions you register | Yes, and they are a risk | They run outside the sandbox with full process rights. Every argument and every byte they read from the guest is attacker-chosen: `Tainted`, `read_guest` and `Sandbox::fuzz_host_fns` help (see below). |
| `hostbound` | Yes | `unsafe_code = "deny"` with two audited exceptions: loading a compile worker's artifact (`src/isolated.rs`) and the Windows Job Object calls (`src/confine.rs`). |
| Wasmtime, Cranelift, `wasmtime-wasi` | Yes | The isolation itself comes from here. |
| OS, hardware | Yes | |

## Who enforces what

Each limit belongs to one of 4 categories. Only the first is a compile-time
property.

1. **Compile time (Rust types).** A module reaches `Sandbox::run` only as a
   `GuestModule`. `Sandbox::compile` is the only constructor, so every module
   that runs has passed the size, validity and import checks. That is the only
   property the type system provides. It does not limit memory, CPU or
   anything else at run time.
2. **Runtime, enforced by Wasmtime and configured by `hostbound`:**
   - fuel, which counts guest instructions
   - a wall-clock timeout for guest code: it yields to Tokio every 100k
     fuel units, and `tokio::time::timeout` stops it at the deadline
   - `max_wasm_stack`
   - the `ResourceLimiter` hooks for memory and table growth and for
     instance, table and memory counts
   - hostcall fuel
   - the WASI resource-table capacity, `max_random_size` and `max_io_size`
   - linear-memory bounds checks
   - the WASI capability model: preopens, no ambient filesystem, no sockets
3. **Runtime, enforced by `hostbound` itself:**
   - the shared byte budget: memory growth, table growth, and host charges
     through `SandboxState::charge`
   - the import allowlist, checked before instantiation
   - the module size cap, checked before compilation
   - the Tokio timeout that cancels a WASI host call that is waiting
   - `read_guest_bytes` size and bounds checks
4. **OS level: `Sandbox::run_isolated` only.** Anything that must hold even if
   Wasmtime has a bug needs process isolation. `run_isolated` compiles and
   runs the guest in a worker process and confines it:
   - Linux: Landlock limits the filesystem to the preopens (kernel 5.13+,
     best effort); a seccomp deny list refuses new processes, `ptrace`,
     cross-process memory access, kernel modules, mounts, namespaces, BPF,
     `io_uring` and, without network grants, sockets.
   - Windows: a Job Object caps committed memory (budget + 512 MiB),
     forbids child processes and kills the worker with the job.
   - macOS: the process boundary only.

   `RunReport` cannot be returned across the boundary, so custom host
   functions are not supported there. The seccomp filter is a deny list, not
   an allow list, and Linux workers get no memory cap (Wasmtime's address
   space reservations rule out `RLIMIT_AS`): put them in a cgroup. A VM is
   still the strongest boundary.

## Threats

| Threat | Mitigation | Enforced by | Covered by `hostile` |
|---|---|---|---|
| Infinite loop in guest code | Fuel, plus the wall-clock timeout | Wasmtime (2) | `infinite-loop` |
| Infinite loop in a start function (runs during instantiation) | Same, applied during instantiation too | Wasmtime (2) | `start-section-loop` |
| Unbounded recursion | `max_wasm_stack` | Wasmtime (2) | `deep-recursion` |
| Memory growth until host OOM | Byte budget through `ResourceLimiter` | hostbound (3) | `memory-grow-flood`, `huge-initial-memory` |
| Table growth until host OOM | `max_table_elements` + byte budget | hostbound (3) | `table-grow-flood`, `huge-initial-table` |
| Host functions allocating unbounded memory for the guest | `SandboxState::charge` against the same budget | hostbound (3), **only if your host functions call it** | tests `host_allocations_are_charged_to_the_budget`, `guest_memory_and_host_allocations_share_one_budget` |
| Oversized guest-to-host copy in one call | Hostcall fuel (WASI), `read_guest_bytes` (custom functions) | Wasmtime (2), hostbound (3) | `hostcall-huge-write` |
| Huge `random_get` | `max_random_bytes` (default 64 KiB; Wasmtime's is 64 MiB) | Wasmtime (2) | `random-get-huge` |
| Opening handles without closing them | Resource-table cap (default 256; Wasmtime's is 1,000,000) | Wasmtime (2) | `fd-table-flood` |
| Blocking a WASI host call (`poll_oneoff` sleep) | Async execution + Tokio timeout drops the call | hostbound (3) | `sleep-forever` |
| Unbounded stdout/stderr | Capped in-memory pipes | `wasmtime-wasi` (2) | `stdout-flood` |
| Calling an ungranted host function | Import allowlist before instantiation | hostbound (3) | `undeclared-host-import` |
| Importing host memory, tables, globals | Only function imports are allowed | hostbound (3) | `memory-import` |
| Legacy or unknown WASI functions | Only known `wasi_snapshot_preview1` names | hostbound (3) | `legacy-wasi` |
| Filesystem escape (`..`, absolute paths) | WASI preopen model (cap-std) | `wasmtime-wasi` (2) | `path-escape`, `absolute-path` |
| Writing through a read-only preopen | `FsPerms::ReadOnly` | `wasmtime-wasi` (2) | test `read_only_preopen_refuses_writes` |
| Network access (modules) | WASI p1 has no socket creation; TCP, UDP and lookup also disabled | `wasmtime-wasi` (2) | `socket-accept` |
| Network access (components) | Without `network` grants, TCP, UDP and name lookup are disabled and no address is allowed. With grants, every connect, send, receive and accept is checked against them, and listening needs a grant | hostbound (3) + `wasmtime-wasi` (2) | tests `sockets_are_refused_without_a_network_grant`, `network_grants_are_enforced_per_address` |
| Compile-time DoS (slow module under the size cap) | `compile_isolated`: worker process killed at a deadline | hostbound (3) | test `isolated` (compile timeout) |
| Reading host environment or arguments | Nothing is inherited | hostbound (3) | test `host_environment_is_not_inherited` |
| Compile-time DoS (huge module) | `max_module_bytes` before compiling | hostbound (3) | `oversized-module` |
| Malformed binary | Wasmtime validation | Wasmtime (2) | `malformed-module` |
| Guest trap crashing the host | Traps are values, not panics | Wasmtime (2) | `unreachable`, `out-of-bounds-load` |

## Code-execution MCP attack classes

Felendler et al. ("From Tool Orchestration to Code Execution: A Study of MCP
Design Choices", arXiv 2602.15945) list 16 attack classes for MCP servers
that run model-written code. For `hostbound mcp`:

| Class | Status | How |
|---|---|---|
| P1.1 Context injection via tool discovery artifacts | Agent side | `run_wasm` exposes no discovery; directory names reach the model only through guest output, which is labelled untrusted |
| P1.2 Semantic manipulation via tool metadata | Detectable | With `--key`, `tools/list` is signed (`_meta["hostbound/tools_signature"]`) |
| P2.1 Code generation hijacking via adversarial inputs | Agent side | Hijacked code still runs under the ceiling; what it can reach is what the next rows bound |
| P2.2 Planning manipulation via malicious tool exceptions | Partly | Errors are fixed server strings plus the guest's trap; guest stdout and stderr are labelled `untrusted-wasm-guest` |
| P3.1 Code-flow injection via untrusted tool outputs | Agent side | Output is labelled and lists its taint sources (`provenance.inputs`) |
| P3.2 Execution sink manipulation (shell/SQL) | By construction | A guest has no shell or SQL; it can call only the imports the policy allows |
| P3.3 Obfuscated or delayed payload execution | By construction, tested | Wasm imports are static: `inspect_wasm` reports every capability however the payload is encoded (`ce_mcp_p3_3_*`) |
| P4.1 Semantic poisoning of decision state | Agent side | Labelled output; signed receipts let a planner check which module produced it |
| P4.2 Structural manipulation of response formats | By construction | The server builds the result JSON; guest bytes appear only as string values |
| P4.3 Authorization state corruption | By construction | Nothing in guest output or a request can raise a limit or add a grant (`requests_never_exceed_the_ceiling`, Kani-proved) |
| P5.1 Dynamic code evaluation | By construction | Wasm cannot create and run new code at run time |
| P5.2 Dangerous system interaction | Tested | An import the policy does not allow is refused before the guest runs (`ce_mcp_p5_2_*`) |
| P5.3 Data exfiltration | Tested | No network without a grant the server has; a read-only grant cannot be written (`ce_mcp_p5_3_*`) |
| P5.4 Filesystem boundary violations | Tested | `..`, absolute paths and traversal out of a preopen fail; a file inside opens (`ce_mcp_p5_4_*`) |
| P5.5 Resource exhaustion | Tested | Fuel, timeout and the memory budget stop the guest (`ce_mcp_p5_5_*`) |
| P5.6 Isolation escape attempts | Mitigated | Compilation runs in a confined worker; `run --isolate` confines the run (Landlock and seccomp, Job Objects) |

"Agent side" classes act on the model before or after a run; hostbound can
only label and sign what it returns. The tests are in `cli/tests/cli.rs`.

## What is proved

Some invariants are checked with Kani, which considers every possible
input, not a sample. The harnesses are in `src/proofs.rs` and `cli/src/mcp.rs`;
`.github/workflows/kani.yml` runs them:
- The memory budget never goes above its limit or below zero, for any
  sequence of charges and releases. `peak` stays between current use and the
  limit.
- Growth past a memory's or table's own maximum is refused without charging
  the budget.
- `Policy::validate` reports a numeric field if and only if its value is out
  of range, and reports every bad field at once.
- A limit in an MCP request never raises the server's ceiling.

What is proved is the Rust logic, not Wasmtime or the compiled code.
Kani does not run on Windows. There, `cargo test` runs the same harnesses
on random inputs, weighted toward boundary values.

## Not covered

- **A custom host function that blocks its thread** (synchronous I/O, a lock,
  `thread::sleep`) cannot be interrupted. The timeout fires only after it
  returns. Keep host functions short and non-blocking.
  `Sandbox::fuzz_host_fns` reports host functions that run past the deadline.
- **A host function that trusts guest values.** Pointers, lengths, indices
  and bytes from the guest are chosen by the attacker (the "tainted data"
  problem of RLBox, USENIX Security 2020). hostbound gives you the tools but
  cannot check your logic: `Tainted<T>` has no `Deref`, so using a guest
  value needs `verify` (with a check) or `into_unverified` (visible in
  review); `read_guest`/`read_guest_str`/`write_guest_bytes` check bounds,
  overflow and size; `Sandbox::fuzz_host_fns` calls each host function with
  edge-case arguments and reports panics. Double fetches cannot come from the
  guest: shared memories are not compiled in, so guest memory does not change
  during a host call. Read each range once and check the copy.
- **A host function that allocates without calling `charge`** is invisible
  to the budget. `hostbound` cannot see allocations it is not told about.
- **Host memory Wasmtime uses for its own bookkeeping** is not counted
  exactly:
  - per-store and per-instance metadata
  - compiled code
  - virtual address reservations for linear memory (4 GiB+ per memory on
    64-bit, reserved but not committed)

  Table growth is charged at one pointer per element, which approximates
  Wasmtime's own accounting.
- **Compilation time.** Module size is capped, but size bounds compile time
  only loosely: wasmtime#15466 reports a 280 KB module that took seconds
  and gigabytes to compile. Cranelift compilation cannot be cancelled, and
  Wasmtime's maintainers state that compile-time sandboxing is outside
  Wasmtime's security model. For modules from untrusted sources, use
  `Sandbox::compile_isolated`: the worker process is killed at the deadline.
  Its memory is not limited by hostbound, so put an OS limit on the worker
  (cgroup, ulimit, Job Object). `compile` and `compile_component` still
  compile in-process.
- **Bulk operations are uninterruptible (wasmtime#14047).** A
  `memory.fill`, `memory.copy` or `memory.init` checks fuel (and so yields
  to the timeout) only once, after it completes (wasmtime#14213). Fuel is charged for it at one
  unit per byte by default, so fuel still bounds total bulk work, but a
  single operation runs to the end. The timeout can therefore overshoot by one operation, and the size
  of that operation is bounded by `memory_budget_bytes`. Measured with the
  default 64 MiB budget: one 56 MiB `memory.fill` took about 11 ms, and a
  300 ms timeout fired at 301.6 ms (`tests/bulk_ops.rs`). Lower the budget
  to tighten this.
- **Fuel on traps (wasmtime#13802).** Fuel spent just before a trap is not
  charged, so `RunReport::fuel_consumed` is a lower bound for trapped runs.
  A guest can only use this to under-report its own cost, not to run
  longer: the timeout still applies.
- **Bugs in Wasmtime, Cranelift or `wasmtime-wasi`**, including the class of
  CVEs this crate's defaults respond to. Keep Wasmtime patched. `hostbound`
  pins a major version and follows its security releases.
- **Side channels** (Spectre-class, timing). Wasmtime has mitigations;
  `hostbound` adds none.
- **Process aborts.** If the host aborts on allocation failure, the audit
  cannot catch it in-process. Run the audit as its own test binary.
- **Components: what is not covered.** Component-model-async (the
  concurrent resource table) is not enabled. Components get no custom host
  functions. A component is allowed at least 32 core instances, tables and
  memories, because ordinary components are made of several. The byte budget
  still bounds what they allocate.
- **Instance pool (`Policy::instance_pool`, off by default).** Async stacks
  are kept between runs and not zeroed, so a stack can hold data from an
  earlier run. Guest code cannot read the native stack, so this matters only
  if a host function leaks uninitialized stack memory to a guest. Linear
  memories and tables are reset between runs as Wasmtime always does. All
  limits stay in force: slots are sized from the policy and the limiter runs
  as usual.
- **Epoch CPU limit (`CpuLimit::Epoch`).** Guest code is stopped by the
  timeout alone, at a loop head or function entry after the next epoch tick
  (1 ms). There is no instruction count, so the stopping point and
  `fuel_consumed` (always `0`) say nothing about cost.
- **Memory safety inside the guest.** The sandbox keeps a guest away from
  the host, not from itself. Linear memory has no guard pages between
  objects, no stack canaries and no ASLR, so a buffer overflow in C, C++ or
  unsafe Rust compiled to Wasm still overwrites neighbouring data and can
  redirect `call_indirect` to any function of the same type (Lehmann, Kinder
  and Pradel, USENIX Security 2020). A guest that processes attacker input
  can therefore be made to return forged results while every limit holds
  (`tests/guest_integrity.rs` shows one). Validate guest output on the host
  as you would any untrusted input. `infer` notes when a module keeps a stack
  in linear memory, makes indirect calls or exports its memory.
- **Timing side channels.** Not prevented, made hard: the WASI clocks step
  every `clock_resolution_ns` (100 µs by default) at secretly jittered
  moments, there are no threads to build a counting timer, and Cranelift's
  Spectre mitigations for heap and table accesses stay on. A guest can still
  use coarse time over many repetitions, and host functions you add can leak
  timing (a host function that answers faster for some inputs is a timer).
  `hostile::timer_resolution` measures the clock a guest sees.
- **Determinism.** Off by default: clocks and randomness come from the host.
  With `deterministic_seed` they are virtual and seeded. Random bytes are then
  predictable, so do not use it for guests that need secrets.
