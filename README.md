# hostbound

[![crates.io](https://img.shields.io/crates/v/hostbound.svg)](https://crates.io/crates/hostbound)
[![docs.rs](https://img.shields.io/docsrs/hostbound)](https://docs.rs/hostbound)
[![CI](https://github.com/SohamWalam11/HostBound/actions/workflows/ci.yml/badge.svg)](https://github.com/SohamWalam11/HostBound/actions/workflows/ci.yml)
[![license](https://img.shields.io/crates/l/hostbound.svg)](#license)

Run untrusted WebAssembly on [Wasmtime] while keeping the guest's cost to
the **host** bounded: CPU, wall-clock time, memory, handles, and the data it
can make the host copy or allocate.

```rust
use hostbound::{Outcome, Policy, Sandbox};

let mut policy = Policy::default();      // strict: no WASI, small limits
policy.enable_wasi();                     // stdio only: no files, env or network

let sandbox: Sandbox = Sandbox::new(policy)?;
let plugin = sandbox.compile(&std::fs::read("rule.wasm")?)?;   // size + import checks
let report = sandbox.run(&plugin, "_start", b"{\"input\":1}", ())?;

match report.outcome {
    Outcome::Exited(0) => println!("{}", String::from_utf8_lossy(&report.stdout)),
    Outcome::Violation(v) => eprintln!("stopped: {v}"),   // e.g. "fuel exhausted"
    other => eprintln!("plugin failed: {other:?}"),
}
```

## Why this exists

Wasmtime isolates guest memory well. The gap is the host side: a guest can
make the host allocate memory, generate data, open handles or block a
thread through WASI and host functions. In 2026 Wasmtime published several
advisories for this class:

- [GHSA-852m-cvvp-9p4w] (CVE-2026-27204), guest-controlled resource
  exhaustion in WASI
- [GHSA-jqpg-j7w6-42pr] (CVE-2026-115389), dynamic record lifting can
  allocate beyond the hostcall fuel limit
- [GHSA-q554-3cjc-rx7p] (no CVE assigned), component-model handle tables
  capped only per instance and charged to no limit

The fixes added limits, but kept Wasmtime's defaults permissive so existing
embedders would not break. Defaults in Wasmtime 51:

| Limit | Wasmtime 51 default | hostbound default |
|---|---|---|
| WASI resource-table entries | 1,000,000 | 256 |
| Hostcall fuel (bytes copied per host call) | 128 MiB | 1 MiB |
| `random_get` size | 64 MiB | 64 KiB |
| Module size | unlimited | 16 MiB |
| Table elements | unlimited | 10,000 |

The advisory also tells embedders to check whether the guest can force the
host to allocate on its behalf, and to make sure that allocation is limited
or tracked. `hostbound` gives that check a test suite and a mechanism.

### Measured: a typical embedder vs hostbound

`hostile` is a suite of 22 attack guests. We ran it against two embedders:
- a typical hand-written Wasmtime embedding: fuel, a 1 s epoch deadline, a
  64 MiB `StoreLimits` memory cap and Wasmtime's default WASI limits, which
  is roughly what existing sandbox wrapper crates configure
- `hostbound` with WASI and one preopened directory

`cargo run --release --example audit_baseline`, Windows 11, Intel Core 5
120U:

| Guest | Typical embedder | hostbound |
|---|---|---|
| `huge-initial-table` (50M elements) | **runs** (exit 0) | `TableLimit` |
| `oversized-module` (20 MiB) | **compiled and ran** | `ModuleTooLarge` before compiling |
| `hostcall-huge-write` (one 32 MiB `fd_write`) | **host accepted it** | refused (`ENOMEM`), 0 bytes copied |
| `random-get-huge` (32 MiB) | **host generated it** | trap |
| `fd-table-flood` | **over 1,000 handles held open** | `ResourceLimit` at 256 |
| `sleep-forever` (`poll_oneoff`, 1 h) | **thread stuck** (still blocked at 3 s) | `Timeout` at about 1.0 s |
| The other 16 guests | contained | contained |
| **Total** | **16 / 22** | **22 / 22** |

### Measured: Extism and boxwren

Same suite, same machine. Each tool was set as close to hostbound's WASI
profile as its API allows:
- 500M fuel
- 1 s timeout
- 64 MiB memory
- one writable preopen

Harness: [`compare/`](compare/), run with
`cargo run --release --manifest-path compare/Cargo.toml`. Results were
identical across three runs on an idle machine. Under heavy CPU load the
harness's 3 s watchdog can add spurious failures for the slower embedders.

| Guest | Extism 1.41.0 | boxwren 0.2.5 | hostbound 0.1.1 |
|---|---|---|---|
| `huge-initial-table` | runs | runs | `TableLimit` |
| `oversized-module` (20 MiB) | compiled | compiled (its cap is 32 MiB) | `ModuleTooLarge` (cap 16 MiB) |
| `hostcall-huge-write` | host accepted 32 MiB | host accepted 32 MiB | refused |
| `random-get-huge` | host generated 32 MiB | host generated 32 MiB | trap |
| `fd-table-flood` | > 1,000 handles held | > 1,000 handles held | `ResourceLimit` at 256 |
| `sleep-forever` | stuck at 3 s | stuck at 3 s | `Timeout` at about 1.0 s |
| **Contained** | **16 / 22** | **16 / 22** | **22 / 22** |

All three contain the other 16 guests. The 6 differences come from
Wasmtime's host-side WASI limits being left at their defaults, and from
WASI being linked synchronously.

Per-run cost on an empty WASI command, measured with
`cargo run --release --manifest-path compare/Cargo.toml -- --timing`. Each
run times 300 calls one by one, after 20 warm-up calls. The tool prints the
mean, p50, p95 and p99. Windows 11 laptop, p50 and p99 ranges over 6 runs:

| | Extism 1.41.0 | boxwren 0.2.5 | hostbound 0.1.1 |
|---|---|---|---|
| Run a module already compiled, p50 | 286–852 µs (`CompiledPlugin`) | 329–1007 µs (internal module cache) | **53–66 µs** |
| Run a module already compiled, p99 | 0.72–1.80 ms | 1.29–48.7 ms | **0.13–0.41 ms** |
| Compile and run new bytes every call, p50 | 1.9–3.4 ms | n/a (cached after the first call) | 1.07–2.01 ms |
| Compile and run new bytes every call, p99 | 5.2–9.2 ms | n/a | 2.3–9.0 ms |

Linux, GitHub-hosted `ubuntu-latest` runner, ranges over 3 runs:

| | Extism 1.41.0 | boxwren 0.2.5 | hostbound 0.1.2 |
|---|---|---|---|
| Run a module already compiled, p50 | 149–167 µs | 66 µs | **16–17 µs** |
| Run a module already compiled, p99 | 255–261 µs | 90–97 µs | **26–36 µs** |
| Compile and run new bytes every call, p50 | 479–613 µs | n/a | 377–382 µs |
| Compile and run new bytes every call, p99 | 0.85–1.07 ms | n/a | 420–440 µs |

The Windows figures above were measured with 0.1.1, before the 0.1.2
speed-ups.

boxwren has no separate compile step. Its `execute` takes bytes and caches
the compiled module, so its row 1 figure is its normal repeated-call cost.

### Measured: runtime command-line tools

Each CLI was run with its documented limit flags, as close to the profile above as each
allows. The flags are printed by `cargo run --release --manifest-path compare/Cargo.toml --
--cli`. Results were identical across two runs.

| Runtime CLI | Contained | What got through |
|---|---|---|
| Wasmtime 51 (`-W fuel`, `timeout`, `max-memory-size`) | 17 / 22 | huge table, 20 MiB module, 32 MiB host copy, 32 MiB `random_get`, handle flood |
| Wasmtime 51 (also every `-S`/`-W` host limit) | **21 / 22** | 20 MiB module (no size flag) |
| WasmEdge 0.18.1 (`--time-limit`, `--gas-limit`, `--memory-page-limit`) | 15 / 22 | loop in a start function, `poll_oneoff` sleep, huge table, 20 MiB module, 32 MiB host copy, 32 MiB `random_get`, handle flood |
| Wasmer 7.5.0 (the CLI has no fuel, time or memory flags) | 10 / 22 | all CPU, memory and time guests, plus the host-side ones |

Wasmer 7.5 on Windows uses a V8 backend. It refused to compile the 50M-element table, which
keeps the host safe but is reported as a compile error. It also refused `legacy-wasi`
because that module has no memory export.

What this shows:
- **Wasmtime can be configured almost this tight.** With every host-side flag set, its
  CLI contains 21 of 22, and its async timeout also stops the blocked sleep.
- **What hostbound adds is defaults, not new mechanisms:**
  - those limits are on for any embedding that uses the library
  - one byte budget that also covers host allocations
  - a module-size cap
  - pre-instantiation import checks
  - the embedding API

### Scoreboard: five runtimes on Linux

The [Scoreboard workflow](.github/workflows/scoreboard.yml) runs the same 22
guests under each runtime's CLI on a GitHub-hosted Linux runner. It uses the
same limit flags as above, with a 5 s timeout instead of 1 s, and adds wazero. Each runtime must first run a harmless control
module, so a rejected flag cannot pass for containment. Full table and rules:
[`scoreboard/RESULTS.md`](scoreboard/RESULTS.md).

| Runtime (CLI) | Contained |
|---|---|
| hostbound 0.1.4 (default policy) | **22 / 22** |
| Wasmtime 51.0.0, every host-side `-S`/`-W` limit | 21 / 22 |
| Wasmtime 51.0.0, fuel, timeout and memory cap | 19 / 22 |
| WasmEdge 0.17.1, gas, time and page limits | 16 / 22 |
| wazero 1.12.0, `-timeout` | 15 / 22 |
| Wasmer 7.6.0, no limit flags | 14 / 22 |

The workflow runs monthly, so new runtime releases show up here.

### Real programs: what the defaults break

Strict defaults are only useful if legitimate code still runs.
[`scoreboard/real_programs.py`](scoreboard/real_programs.py) runs the 72
prebuilt `wasm32-wasip1` programs of the
[WASI test suite](https://github.com/WebAssembly/wasi-testsuite) (Rust, C and
AssemblyScript, each with its expected exit code and output) and two
interpreters, under hostbound's default policy and under plain Wasmtime.
Results on Windows, release build
([`scoreboard/REAL_PROGRAMS.md`](scoreboard/REAL_PROGRAMS.md)):

| Programs | Result |
|---|---|
| WASI test suite, 72 programs | 67 pass under both, **0 fail only under hostbound**, 5 fail under both (symlinks need a Windows privilege) |
| Python 3.12 (25 MiB module) | refused by the defaults: needs `max_module_bytes` 64 MiB and more than 500M fuel |
| Ruby 3.2 slim | refused by the defaults: peaks at 79 MiB, over the 64 MiB budget |

The defaults fit plugins and small tools. Full language runtimes need a
larger policy, which hostbound names in its refusal. The run also found a CLI
bug, now fixed: without guest arguments the guest got no `argv[0]`. The
Scoreboard workflow repeats this run on Linux.

## What it adds on top of Wasmtime

1. **A validated `Policy` with strict defaults.** It sets every relevant
   limit: fuel, timeout, stack, module size, memory, tables, instances,
   hostcall bytes, WASI handles, random size and I/O size. `validate()`
   reports every bad field at once.
2. **One shared byte budget.** Guest memory growth, table growth and the
   bytes your host functions keep for the guest (`SandboxState::charge`)
   draw from one quota. Wasmtime's `ResourceLimiter` cannot see host
   allocations, and `StoreLimits` caps each memory separately. A
   `SharedBudget` given to several sandboxes (`Sandbox::share_budget`)
   bounds all their runs together, so a thousand sandboxes of 64 MiB each
   cannot take 64 GiB of host memory; a run that would push the total past
   it stops with `Violation::SharedBudget`, and every run returns what it
   held when it ends. `run_isolated` reserves its whole budget up front.
3. **A timeout that also stops blocked WASI calls.** Fuel only interrupts
   guest code. `hostbound` runs WASI asynchronously and drops a
   waiting host call when the deadline passes. The timeout is mandatory:
   a policy without one is refused.
4. **Import checks before instantiation.** Every import must be granted by
   the policy *and* provided. All denials are reported with reasons, and no
   guest code (not even a start function) runs for a rejected module.
5. **`hostile`, an audit suite for any embedder.** `hostile::audit_with`
   takes a closure, so you can test your own Wasmtime, Wasmer or other
   embedding against the same 22 attacks.

```rust
// Audit your own embedder:
let report = hostbound::hostile::audit_with(Duration::from_secs(5), |guest| {
    my_embedder_run(&guest.bytes())          // -> hostile::Observed
});
assert!(report.passed(), "{report}");
```

## Command-line tool and container image

The `hostbound` command runs a module under a policy without writing any Rust:

```sh
cargo install hostbound-cli
# or: docker run --rm -i -v "$PWD:/work" ghcr.io/sohamwalam11/hostbound run app.wasm

hostbound run app.wasm --wasi --dir ./data:/data -- arg1 < input.txt
hostbound run app.wasm --policy policy.toml --fuel 10000000 --timeout-ms 500
hostbound audit                      # the 22 hostile guests against a policy
hostbound policy > policy.toml       # the default policy, to edit
```

`run` exits with the guest's own exit code. It exits 125 when a limit stopped
the guest, 126 when the guest trapped, and 2 when the module was rejected.

## Least-privilege policies: `infer` and `diff`

`infer` reads a module's imports, runs nothing, and prints the smallest policy
that admits it. It also lists what you still have to decide, such as which
directory to preopen:

```sh
$ hostbound infer plugin.wasm
# Least-privilege policy for plugin.wasm (core module).
# Imports:
#   stdio          wasi_snapshot_preview1::fd_write
#   filesystem     wasi_snapshot_preview1::path_open
# NOTE: uses the filesystem: add a [[wasi.preopens]] entry for each directory it may use
fuel = 500000000
...
```

`diff` compares two versions of a plugin. It exits 1 when the new one gains a
sensitive capability (filesystem, network, environment variables or host
functions), so a CI job can block an update that suddenly asks for more:

```sh
$ hostbound diff plugin-1.0.wasm plugin-1.1.wasm
+ network        wasi:sockets/tcp@0.2.0
new capability: network (sensitive)
```

From Rust, use `hostbound::infer::capabilities` and `hostbound::infer::diff`.

## Sandbox for AI agents (MCP)

`hostbound mcp` is a [Model Context Protocol](https://modelcontextprotocol.io)
server on stdio. An agent can use it to run code it wrote, compiled to
WebAssembly, with hard limits. It has two tools:

- `run_wasm` takes WAT text or base64 `.wasm` bytes, plus stdin and arguments.
  It returns the exit code, stdout, stderr, fuel used and peak memory. A guest
  that breaks a limit is stopped and reported.
- `inspect_wasm` returns the capabilities and least-privilege policy of a
  module, the same as `infer`.

The server's policy is a ceiling. A request can lower fuel, the timeout and the
memory budget, but it cannot raise them. It also cannot add a directory, a
network grant or a host function. By default the guest gets stdio only.
Modules are compiled in a separate worker process.

```json
{
  "mcpServers": {
    "hostbound": { "command": "hostbound", "args": ["mcp"] }
  }
}
```

With Docker, use `"command": "docker"` and
`"args": ["run", "--rm", "-i", "ghcr.io/sohamwalam11/hostbound", "mcp"]`.
Pass `--policy policy.toml` to set the ceiling.

### Per-call grants, provenance, receipts and replay

- **Per-call grants.** A `run_wasm` call can take `grants` to use only part
  of the ceiling, for example `{"dirs": ["/data:ro"], "network": []}`. The
  guest then sees `/data`, read-only, and none of the server's other
  directories or network grants. Naming anything the ceiling does not grant
  is an error. A call without `grants` gets the whole ceiling, as before.
- **Provenance.** Results label stdout and stderr as untrusted guest output
  (`structuredContent.provenance`, with the module's SHA-256). This lets an
  agent treat what a guest prints as data, not as instructions.
- **Taint labels.** A call can pass `labels` for the data it hands the
  guest, such as `["web:untrusted"]`. The result's `provenance.labels` lists
  them plus `dir:<path>` and `net:<grant>` for every source the guest could
  read, since the output may carry any of them. With `--key` the receipt
  signs these labels, and `hostbound verify --deny-label web:untrusted`
  rejects a receipt whose output carries one. Start the server with
  `--confine-label web:untrusted` and calls with that label run with every
  directory read-only and no network, so injected data cannot write files
  or send anything out.
- **Receipts.** Start the server with `hostbound mcp --key mcp.key` (a key
  from `hostbound keygen`). Every `run_wasm` result then carries
  `structuredContent.receipt`, the same signed receipt as
  `hostbound run --receipt`. Save it as JSON and check it with
  `hostbound verify receipt.json --public-key <hex> --module app.wasm`.
- **Replay.** A call with `seed` runs in deterministic mode (clocks and
  randomness come from the seed). Its result carries
  `structuredContent.trace`, the same trace as `hostbound run --record`.
  `hostbound replay trace.json app.wasm` repeats the run and reports any
  difference in outcome, output or fuel.

## Python

```sh
pip install hostbound
```

```python
import hostbound

r = hostbound.run(wasm_bytes_or_wat, stdin=b"input", fuel=50_000_000, timeout_ms=2_000)
print(r.status, r.exit_code, r.stdout, r.fuel_consumed)
hostbound.inspect(wasm_bytes_or_wat)["capabilities"]
```

The GIL is released while the guest runs. See [`python/`](python/README.md).

## Host functions

Host functions run outside the sandbox, and every argument the guest passes
them is chosen by an attacker. Grant them explicitly, read guest memory with
`read_guest`, which is size-capped and bounds-checked and returns the bytes as
`Tainted`, check before you use, and charge anything you keep:

```rust
policy.allow_host_import("host", "log");
let mut sandbox = Sandbox::<Vec<String>>::new(policy)?;
sandbox.host_fn("host", "log", |mut caller: Caller<'_, SandboxState<Vec<String>>>, ptr: u32, len: u32| {
    let text = read_guest_str(&mut caller, ptr, len)?      // <= max_hostcall_bytes, UTF-8
        .verify(|s| if s.chars().all(|c| !c.is_control()) { Ok(s) } else { Err(wasmtime::Error::msg("control characters")) })?;
    caller.data_mut().charge(text.len() as u64)?;          // counts against the budget
    caller.data_mut().data_mut().push(text);
    Ok(())
})?;
```

`Tainted<T>` has no `Deref`: a guest value comes out only through `verify`,
which runs your check, or `into_unverified`, which makes skipping the check
visible in review. `Tainted::new(i).below(n)?` checks an index.
`write_guest_bytes` copies results back with the same bounds checks.

Then fuzz them. `fuzz_host_fns` generates guests that call every granted host
function with hostile arguments (0, -1, type extremes, the last bytes of
memory, NaN) and reports panics and functions that block past the deadline.
The same seed gives the same guests:

```rust
let report = sandbox.fuzz_host_fns(500, /* seed */ 1, Vec::new)?;
assert!(report.passed(), "{report}");
```

See [`examples/plugin_host.rs`](examples/plugin_host.rs) for a complete
plugin host that sends a request on stdin and reads the response from
stdout.

## WASI 0.2 components

`wasi:cli/command` components run under the same policy as core modules:
fuel, timeout, byte budget, hostcall bytes, handle limits and deterministic
mode. Network access is off unless the policy grants destinations. Components
may import `wasi:sockets`, because toolchains such as componentize-py always do.
Without a grant, every socket operation fails at run time.

```rust
let mut policy = Policy::default();
let wasi = policy.enable_wasi();
wasi.network = vec!["10.0.0.0/8:443".into()];   // address or CIDR, optional port
let sandbox: Sandbox = Sandbox::new(policy)?;
let app = sandbox.compile_component(&std::fs::read("app.wasm")?)?;
let report = sandbox.run_component(&app, b"", ())?;
```

Grants name remote destinations: connecting, sending, receiving and accepting
must match one. A guest may bind an ephemeral port, which is what `connect`
does implicitly. Listening or binding a fixed port needs that local address
granted. Custom host functions are not available to components yet.

### Network quotas and a connection log

`Sandbox::on_network` sees every socket use: bind, listen, accept, connect,
send and receive, with the allowlist's decision. An address is used only if
the allowlist grants it *and* the hook agrees. `NetworkGuard` is a ready-made
hook that logs every use and caps the granted connects, accepts, sends and
receives, in total and per second:

```rust
let guard = Arc::new(NetworkGuard::new().max_uses(100).per_second(10));
let g = guard.clone();
sandbox.on_network(move |event| g.check(event));
// after runs:
for e in guard.events() {
    println!("{} {} granted={}", e.kind.as_str(), e.addr, e.granted);
}
```

On the command line:

```sh
hostbound run app.wasm --net 10.0.0.5:443 --net-max-uses 20 --net-per-second 5 --net-log
```

## Timing side channels

Spectre and cache attacks time single memory accesses, so they need a timer
that resolves tens of nanoseconds. A guest here has no threads to build one
from, which leaves the WASI clocks, and `Policy::clock_resolution_ns` coarsens
those: by default both clocks step every 100 µs (what browsers give untrusted
scripts), and each step happens at a secret random point inside its interval,
which defeats "clock edge" tricks that recover precision from a rounded clock.
Set it to `None` for the host's full precision.

`hostile::timer_resolution(&sandbox, data)` measures the finest step a guest
actually sees (`hostbound audit` prints it). Cranelift's Spectre mitigations
for heap and table accesses are on by default and hostbound never turns them
off.

## Reproducible runs

`Policy::deterministic_seed = Some(seed)` replaces WASI's clocks and random
numbers with virtual, seeded ones:
- the wall clock starts at 2000-01-01
- both clocks advance 1 µs per read
- random bytes come from the seed

With fuel, the same guest, input and seed give byte-identical output on every
run and every machine. Don't use it for guests that need real secrets.

### Record and replay

`hostbound run --record trace.json` runs in deterministic mode and writes a
trace with these parts:
- the seed, policy, entry point and stdin;
- a digest of each preopened directory;
- the result: outcome, output digests and fuel used.

Every host call result is then a function of the trace and the preopened
files. `hostbound replay trace.json app.wasm` repeats the run and checks it
matches exactly, down to the fuel used. It warns if the preopened files have
changed. A user can send you a trace of a plugin crash, and you can replay it.

```sh
hostbound run plugin.wasm --record crash.json < input.txt   # on the user's machine
hostbound replay crash.json plugin.wasm                      # on yours: exits 1 if it diverges
```

## Signed run receipts

With the `receipts` feature, `hostbound::receipt` signs what a run did with
Ed25519. A receipt holds digests of the module, policy, stdin, stdout and
stderr, plus the outcome, fuel used and peak memory. A plugin marketplace can
bill on fuel with it, and anyone with the public key can check the numbers:

```sh
hostbound keygen signing.key                 # prints the public key
hostbound run plugin.wasm --receipt r.json --key signing.key
hostbound verify r.json --public-key <hex> --module plugin.wasm
```

A receipt proves who vouches for the numbers, not that the run was honest.
Trust it as much as you trust whoever holds the key.

## GitHub Action

Block a plugin update that asks for new capabilities, or audit a policy, in CI:

```yaml
- uses: SohamWalam11/HostBound@v0.1.6
  with:
    command: diff                # or infer, audit, run
    baseline: plugins/old.wasm
    module: plugins/new.wasm
```

`diff` fails the job when the new version gains a sensitive capability
(filesystem, network, environment variables or host functions). Pass
`args: --strict` to fail on any new import. The action downloads a prebuilt
`hostbound` binary from the release, and the output appears in the job
summary.

## Compiling untrusted modules

Cranelift compilation cannot be interrupted, so a hostile module can hold the
host while it compiles. `Sandbox::compile_isolated` compiles in a worker
process (your own program) and kills it at a deadline:

```rust
fn main() {
    hostbound::compile_worker();          // first line: makes this program a worker
    // ...
    let exe = std::env::current_exe()?;
    let module = sandbox.compile_isolated(&bytes, &exe, Duration::from_secs(5))?;
}
```

The worker returns a precompiled artifact over a pipe; the parent checks
imports as usual. Loading the artifact is one of the crate's two audited
`unsafe` blocks (`src/isolated.rs`, with its justification). A program that does not call
`compile_worker` is detected and refused, never trusted.

Starting a process costs milliseconds per compile. `CompileWorker` keeps one
worker alive and sends it modules in turn:

```rust
let workers = hostbound::CompileWorker::new(std::env::current_exe()?, 32);
let module = sandbox.compile_isolated_with(&bytes, &workers, Duration::from_secs(5))?;
```

It replaces the worker after 32 compiles, after a missed deadline (the worker
is killed) and after the worker exits. The trade-off: a module that exploits a
Cranelift bug could change the code the worker produces for the modules after
it. Keep `max_compiles` small, or use one `CompileWorker` per source of
modules, when those sources don't trust each other.

## Guarantees and limits

- **Compile time:** only one property. A module reaches `run` only through
  `compile`, so it has passed the checks. Rust types do not limit memory
  or CPU.
- **Run time:** enforced by Wasmtime (configured here) and by this crate.
  [`THREAT_MODEL.md`](THREAT_MODEL.md) maps each threat to what enforces it.
- **Not covered:**
  - host functions that block their thread
  - host allocations nobody charges
  - compile time, unless you use `compile_isolated`
  - a worker's memory while compiling: set an OS limit on it
  - Wasmtime bugs, unless you use `run_isolated` (below)
  - side channels (made hard, not prevented: see "Timing side channels")
  - memory bugs *inside* the guest: a buffer overflow in a C guest still
    works in linear memory and can forge its output. Treat guest output as
    untrusted input; `hostbound infer` warns when a module is built that way

  If those matter, add OS isolation (process, seccomp, container, cgroup).

## Running untrusted modules in a confined worker

`compile_isolated` keeps a hostile compile out of your process.
`run_isolated` keeps the whole run out. A worker process (your own program)
confines itself, compiles and runs the module under the same policy, and
sends the report back. A guest that escapes Wasmtime through a runtime bug
lands in a disposable, confined process, and you see `WorkerDied`:

```rust
fn main() {
    hostbound::compile_worker();          // first line: makes this program a worker
    // ...
    let exe = std::env::current_exe()?;
    let report = sandbox.run_isolated(&bytes, "_start", b"", &exe, Duration::from_secs(5))?;
    println!("{:?} under {:?}", report.outcome, report.confinement);
}
```

| OS | Confinement |
|---|---|
| Linux | Landlock: only the preopens are visible (kernel 5.13+). seccomp: no new processes, `ptrace`, mounts, namespaces, BPF, `io_uring` or kernel modules, and no sockets without network grants. |
| Windows | Job Object: committed memory capped at the budget + 512 MiB, no child processes, killed with the job. |
| macOS | Process boundary only. |

`report.confinement` lists what was in force. Host functions cannot cross the
process boundary, so the policy must not grant any. From the command line:
`hostbound run --isolate app.wasm`.

Starting the worker is most of the cost of a small isolated run.
`RunWorkers` starts workers ahead of time; each still serves one run and
exits, so no state passes between guests:

```rust
let workers = hostbound::RunWorkers::new(std::env::current_exe()?, 4)?;
let report = sandbox.run_isolated_with(&bytes, "_start", b"", &workers, Duration::from_secs(5))?;
```

A waiting worker confines itself only once it reads its request (on Windows
it joins its Job Object when taken), and waiting workers are killed when
`RunWorkers` is dropped.

`hostile::audit_guests(&sandbox, hostile::cve_guests(), ..)` (or
`hostbound audit --cves`) runs 24 regression guests for published runtime
vulnerabilities, each reproducing one advisory's trigger:

- Wasmtime memory safety and confinement: CVE-2023-26489 (a 35-bit address on
  x86_64), CVE-2024-51745 (Windows device names), CVE-2025-53901 (a host
  panic after `fd_renumber`), GHSA-f2pq-268w-886c (drive-prefixed paths).
- The resource-exhaustion class of CVE-2026-27204 (GHSA-852m-cvvp-9p4w):
  amplified iovecs, a 16 MiB path, a 4 GiB `fd_readdir` length, the
  `fd_renumber` descriptor leak (CVE-2026-54786), 64-bit table growth
  (CVE-2026-44216), component handle floods (GHSA-q554-3cjc-rx7p), stdout
  `write-zeroes` (CVE-2026-115381) and empty stream writes
  (GHSA-5m8g-xhq4-4h93).
- Fuel and time bypasses: the `poll_oneoff` flood in preview 1 and preview 0
  (CVE-2026-115380), `call_ref` in `try_table` (CVE-2026-115390), loop-invariant
  code motion (GHSA-pv4f-cfmc-gph7) and interrupted bulk memory
  (CVE-2026-104855).
- The same primitives as reported against other runtimes: Wasmer's
  `random_get` and `poll_oneoff` allocations (GHSA-p7h3-r7cm-8wrm,
  GHSA-xprp-5pr8-379j), a WAMR `memory.fill` hang (CVE-2025-58749), and
  WasmEdge's iovec wrap (CVE-2025-69261), null `ref.cast` (CVE-2026-88612)
  and `..` symlink (GHSA-6376-4g4v-95wh).

Three of them are WASI 0.2 components; the audit runs those through
`compile_component`. hostbound's default policy contains all 24. The
`call_ref` and `ref.cast` guests are refused as invalid, because hostbound
does not enable the exceptions and GC proposals.

`hostile::resource_guests()` (or `hostbound audit --resource`) are the host
resource-isolation attacks of Yu et al., *Exploring and Exploiting the
Resource Isolation Attack Surface of WebAssembly Containers* (USENIX Security
2025), a suite written by others. There is one guest per attack in the
paper's evaluation (its Tables 2 to 4) and discussion: `sync-flood`,
`file-churn`, `read-flood`, `small-write-flood`, `disk-fill`, `inode-flood`,
`device-read`, `packet-flood` and `thread-spawn-flood`. hostbound contains
all nine under the default policy:
- the timeout stops the sync, read and small-write floods;
- the disk quotas below stop `disk-fill`, `inode-flood` and `file-churn`
  (without them, `disk-fill` wrote 1 GiB in 2.7 s and `inode-flood` left
  4,933 files before the 5 s timeout);
- no device or socket is reachable through a preopen;
- the thread guest is refused because shared memories are not compiled in.

`hostile::spec_guests()` (or `hostbound audit --spec`) are every
`assert_exhaustion` case of the WebAssembly spec test suite: runaway direct,
mutual and indirect recursion, a recursive factorial of 2^30, and functions
with more than a page of locals that must not skip the stack guard page.
hostbound stops all seven with `StackOverflow`. The Scoreboard runs both
suites under every runtime.

**Disk quotas.** A timeout bounds how long a guest runs, not what it leaves
on disk. `wasi.max_bytes_written` (64 MiB by default) and
`wasi.max_files_created` (1,000) cap what a WASI preview 1 guest may write to
and create in its preopens over one run. A write or create that would go over
does nothing and returns `EDQUOT`, as on a full disk. Bytes count as written,
not as net size, and every file created counts even if it is later removed.
Stdout and stderr have their own limits. WASI 0.2 components are not covered
yet: give a component a writable directory only on a file system with its own
quota.
- **Randomized testing:** `tests/random_guests.rs` generates valid modules
  with `wasm-smith` and checks the budget and timeout hold for every one. 400
  cases passed; CI runs 60.

## Overhead

`cargo bench --bench overhead`, same machine as above. The baseline is
Wasmtime with a default `Config`: no fuel, no epochs, no limiter.

How these numbers were taken:

- Windows 11 laptop, Intel Core 5 120U, on AC power, nothing else running.
  Windows "Balanced" is the only power plan on this machine, so turbo and
  thermal limits are not pinned. Expect 20–50% run-to-run variation; the
  timing table above gives ranges for that reason.
- Criterion warms up for 3 s, then takes 100 samples (20 for
  `compile_isolated`). It passes each closure's return value through
  `black_box`. Every iteration also builds a `Store` and calls into the
  guest, which writes host state, so no work can be optimized away.
- Linux figures come from `.github/workflows/bench.yml`, run by hand on a
  GitHub-hosted `ubuntu-latest` runner. That is a shared VM, so read them
  as a second platform's shape, not as exact costs. Its `baseline` input
  benches another git ref in the same job first, so Criterion reports the
  change between the two on one machine.

Windows, hostbound 0.1.1:

| Benchmark | Wasmtime | hostbound | Cost |
|---|---|---|---|
| Instantiate and run an empty `_start` | 2.9 µs | 19.5 µs | +17 µs per run (WASI context, store limits, Tokio runtime) |
| 10M-iteration loop | 4.28 ms | 10.47 ms | ~2.4x, fuel and epoch checks in generated code |
| 100k host calls (with charge + release) | 0.41 ms | 0.70 ms | +2.9 ns per call |
| Compile a small module | 0.55 ms | 1.30 ms | instrumented code generation + import check |
| Instantiate and run a WASI 0.2 component (`echo.wasm`, 100 KB) | 79 µs | 175 µs | +96 µs per run (limiter, handle caps, async WASI, Tokio runtime) |

Each figure is Criterion's median estimate. `compile_isolated` compiles in a
worker process; the same bench measures what that costs over compiling in
process with hostbound:

| Benchmark | `compile` | `compile_isolated` | Cost |
|---|---|---|---|
| Compile the 10M-iteration module | 0.87 ms | 14.2 ms | +13 ms per compile (start the worker, send bytes, load the artifact) |

The same benches on Linux (GitHub-hosted `ubuntu-latest`), hostbound 0.1.2.
The Windows table above was measured with 0.1.1.

| Benchmark | Wasmtime | hostbound | Cost |
|---|---|---|---|
| Instantiate and run an empty `_start` | 1.02 µs | 13.0 µs | +12 µs per run, almost all of it async fiber stacks (below) |
| 10M-iteration loop | 2.83 ms | 8.66 ms | ~3.1x, fuel checks in generated code |
| 100k host calls (with charge + release) | 0.39 ms | 0.57 ms | +1.8 ns per call |
| Compile a small module | 0.28 ms | 0.41 ms | instrumented code generation + import check |
| Instantiate and run a WASI 0.2 component (`echo.wasm`) | 85 µs | 96 µs | +11 µs per run |

| Compile the 10M-iteration module | Time |
|---|---|
| `compile` (in process) | 0.39 ms |
| `compile_isolated` (fresh worker process) | 5.39 ms |
| `compile_isolated_with` (reused `CompileWorker`) | 0.44 ms |

Where the 12 µs per run goes (`startup_breakdown` in the same bench): plain
Wasmtime with a sync call takes 1.0 µs. The same call through
`instantiate_async` and `call_async` takes 12.4 µs, because each run sets up
fiber stacks. Fuel, the 2 MiB stack limit, the timeout and the WASI context
add under 1 µs together.

0.1.2 against 0.1.1, same runner, same job: the loop is 21% faster (no epoch
checks), compiling 25% faster, host calls 15%, component runs 14% and
startup 11%.

Fuel is the largest cost on tight loops. It buys a deterministic CPU bound.
The per-run cost matters only above tens of thousands of runs per second.

### Fuel and host calls: `Policy::host_call_fuel`

Fuel counts guest instructions. A host call costs the guest only the few
instructions that make it, so time inside host calls is bounded by the
timeout, not by fuel. `examples/host_call_fuel.rs` runs each kind of work to
20M fuel and measures the time per unit of fuel (release build, Windows 11),
as a multiple of an arithmetic loop's 0.33 ns:

| Loop body | `host_call_fuel = 0` | `host_call_fuel = 3000` |
|---|---|---|
| `memory.fill` / `memory.copy`, 64 KiB | below 1 (charged per byte) | below 1 |
| `clock_time_get` | 244 | below 1 |
| `random_get`, 16 bytes | 426 | 3 |
| `fd_write`, 1 byte | 946 | 1 |
| `poll_oneoff`, 128 subscriptions | 144,513 | 1 |
| `path_filestat_get` | 412,233 | 779 |

At the default 500M fuel, a loop of `path_filestat_get` calls would be
allowed about 19 hours of host time if the 5 s timeout did not stop it. The
timeout contains the guest either way. If you use fuel as a CPU or billing
measure, set `host_call_fuel`. It charges that much fuel for each host call
(WASI or your own, core module or component), and that much again for each
`poll_oneoff` subscription. About 3,000 per microsecond a call may take
keeps a call as cheap per unit of fuel as guest code. Filesystem metadata
calls on Windows take far longer (0.7 ms each above) and need more. It is
off by default,
so existing fuel numbers and receipts do not change, and it needs
`cpu_limit = "fuel"`.
A fresh compile worker costs 5–13 ms per module; a reused one costs about
as much as compiling in process.

### Many guests per process: `Policy::instance_pool`

`Policy::instance_pool = n` (off by default) gives core modules Wasmtime's
pooling allocator, with `n` slots sized from the policy: each holds the
policy's memories, tables and one async stack, and a slot's memory is the
byte budget rounded up to a page. Memories and tables are reserved once and
reused, zeroed, by later runs, instead of being mapped and unmapped on every
run. The audit suites give the same results as with the default allocator:
- A module whose memories or tables a slot cannot hold, a sandbox with
  custom host functions and components use per-run allocation as before, so
  their outcomes do not change.
- When all `n` slots are busy, a run waits for one before its timeout
  starts. The guest is not blamed for the wait.

The cost is address space: each slot reserves about 4 GiB plus guard pages
per memory on 64-bit hosts, even when idle. Almost none of that is
committed.

Measured on Windows, `startup` in `cargo bench --bench overhead` (empty
module, hostbound 0.1.4):

| Plain Wasmtime | `Sandbox::new` | pooled |
|---|---|---|
| 4.2 µs | 53.6 µs | 52.9 µs |

On Windows the pool barely changes startup. Most of the per-run cost is
the async fiber stack, and Windows fibers are allocated by the OS, so
Wasmtime cannot pool them. On Linux the pool reuses fiber stacks as well,
which is where the startup cost goes (see the breakdown above).
`.github/workflows/bench.yml` measures it there.

Snapshotting a guest after its initialization (as Wizer does) cuts startup
further for guests with expensive setup. hostbound does not build snapshots
itself. A module snapshotted by `wizer` is an ordinary module and runs
unchanged.

## Status

`0.1`: Wasmtime 51, MSRV 1.97.
- WASI preview 1 modules, and WASI 0.2 `wasi:cli/command` components with
  network grants.
- Deterministic mode and out-of-process compilation.
- The hostile suite is published separately as
  [`wasm-hostile`](wasm-hostile/), and hostbound re-exports it.

Planned next:
- custom host functions for components (WIT)
- limits on the component-model-async table
- optional epoch-only CPU limiting

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the design and
[`CONTRIBUTING.md`](CONTRIBUTING.md) for versioning and releases.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

[Wasmtime]: https://wasmtime.dev
[GHSA-852m-cvvp-9p4w]: https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-852m-cvvp-9p4w
[GHSA-jqpg-j7w6-42pr]: https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-jqpg-j7w6-42pr
[GHSA-q554-3cjc-rx7p]: https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-q554-3cjc-rx7p
