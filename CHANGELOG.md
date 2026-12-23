# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses semantic versioning as described in `CONTRIBUTING.md`.

## [Unreleased]

### Added

- EscapeBench-Wasm (`tests/escape_bench.rs`, `scoreboard/ESCAPEBENCH.md`):
  12 sandbox-escape scenarios in the shape of SandboxEscapeBench, for a
  Wasm sandbox. Path traversal, symlinks, read-only tampering, CPU and
  disk exhaustion, each with a reference exploit and an oracle, plus two
  misconfigured controls whose exploit must succeed. The same scenarios
  can be given to an agent through `hostbound mcp`.
- Taint labels for MCP runs. `run_wasm` takes `labels` for the data a call
  passes in; `provenance.labels` returns them plus `dir:<path>` and
  `net:<grant>` for each source the guest could read, and receipts sign
  them (receipt format 3; unlabeled receipts stay format 2).
  `hostbound mcp --confine-label L` runs calls labeled `L` with read-only
  directories and no network; `hostbound verify --deny-label L` rejects
  receipts whose output carries `L`. In the library:
  `receipt::run_labels` and `ReceiptSigner::sign_labeled`.
- `Policy::host_call_fuel`: fuel charged for each host call, and again for
  each `poll_oneoff` subscription, so fuel bounds time spent in host calls
  too. Off by default. Fuel alone let a loop of `path_filestat_get` calls
  spend ~500,000x more time per unit of fuel than guest code;
  `examples/host_call_fuel.rs` measures it. `fuel_consumed` includes the
  charges. Rejected with `cpu_limit = "epoch"`.

- `examples/fuel_oracle.rs`, a differential fuel oracle run in CI: it
  generates loop guests around loop-invariant work, runs each to the same
  fuel under Cranelift and Winch, and fails when the outcome or fuel
  differs or when Cranelift takes over 3x Winch's time per unit of fuel
  (the GHSA-pv4f-cfmc-gph7 class). A new seed every CI run.
- The 16 code-execution MCP attack classes of Felendler et al. (arXiv
  2602.15945) mapped in `THREAT_MODEL.md`, with end-to-end tests through
  `hostbound mcp` for path traversal, writes through a read-only grant,
  dangerous imports, memory exhaustion and obfuscated payloads.
- Scoreboard overshoot ratios (the first part of ContainBench,
  `scoreboard/CONTAINBENCH.md`): for every guest and runtime, wall clock
  over the timeout, RSS above the runtime's baseline over the memory limit,
  and bytes left over the disk limit; worst and median per runtime in
  `SCOREBOARD.md`.
- Kani proves the memory budget's invariant (`used <= peak <= limit`) for
  sequences of any length, by induction: `new` establishes it and `charge`
  and `release` keep it from every state that satisfies it. The earlier
  proof followed 4 operations. The Kani workflow also runs when
  `Cargo.lock` changes.
- MCP server: `inspect_wasm` returns the module's `module_sha256`, and
  `run_wasm` takes `expect_sha256` and refuses a different module, so a
  module cannot be swapped between inspection and run. With `--key`,
  `tools/list` carries an Ed25519 signature over the tool definitions
  (`_meta["hostbound/tools_signature"]`), so a client can detect altered
  descriptions. Run results list the outside data the guest could read
  (`provenance.inputs`: directories and network grants).
- `ReceiptSigner::sign_statement` and `receipt::verify_statement`: signed
  statements bound to a kind, never valid as receipts.
- `hostile::cve_guests` grows from 3 to 24 guests. The new 21 reproduce the
  triggers of published resource-exhaustion, fuel-bypass and confinement
  advisories: the CVE-2026-27204 class and its follow-ups in Wasmtime, and
  the same primitives in Wasmer, WAMR and WasmEdge. Three are WASI 0.2
  components.
- `HostileGuest::is_component`, and a `component` field in the
  `wasm-hostile export` manifest. `hostile::audit_guests` runs component
  guests through `Sandbox::compile_component`.
- `engine_fingerprint(policy)`: 16 hex digits that change with the Wasmtime
  version, the compiler and its settings, and the target. Receipts (now
  format 2) and recorded traces store it. `hostbound replay` names an engine
  change as the likely cause when a replay differs. Format 1 receipts still
  verify.

### Changed

- `deterministic_seed` now also turns on the settings in Wasmtime's
  determinism guide: NaN canonicalization, deterministic relaxed SIMD, and
  no copy-on-write memory initialization (which made instantiation use
  different fuel on different hosts). Fuel and floating-point results of a
  deterministic run are then the same on every CPU.

### Fixed

- A guest looping on host calls could run far past its timeout under the
  fuel limit: each call burns little fuel, so thousands of them fit between
  the fuel yields that let the timeout fire. A 200 ms run of the
  `stdout-flood` guest stopped after 1.6 s on Windows. Host calls made after
  the deadline now end the run with `Violation::Timeout`.
- `hostile::audit` and `hostile::audit_guests` no longer count compile time
  against a guest's time bound (the policy timeout plus one second). On slow
  CI runners, compiling took more than the spare second and failed guests
  that stopped on time. Guests are compiled first; the bound covers the run.

## [0.1.6]

Faster and better-contained runs: instance pooling, an epoch CPU mode, Winch,
disk quotas, a shared budget, confined run workers started ahead of time,
and outside attack suites.

### Added

- `RunWorkers` and `Sandbox::run_isolated_with`: run workers started ahead
  of time, so an isolated run does not wait for a process to start. Each
  worker still serves one run and exits; a replacement starts in the
  background.
- `run_isolated` waits for the worker's report pipe to close instead of
  checking the worker every 2 ms.
- `Tainted<T>`: guest-supplied values that must be checked (`verify`,
  `below`) or explicitly released (`into_unverified`) before use.
  `read_guest` and `read_guest_str` return guest bytes as `Tainted`;
  `write_guest_bytes` copies results back with bounds checks.
- `Sandbox::fuzz_host_fns`: runs every granted host function from generated
  guests with edge-case arguments and reports panics and blocking, with a
  seed for replay.
- `Sandbox::run_isolated`: compiles and runs a module in a worker process
  confined by the OS (Landlock and seccomp on Linux, a Job Object on
  Windows), so a Wasmtime bug reaches the worker, not the host.
  `hostbound run --isolate` in the CLI.
- `hostile::cve_guests` and `audit_cves` (`hostbound audit --cves`):
  regression guests for CVE-2023-26489, CVE-2024-51745 and CVE-2025-53901.
  `wasm-hostile` 0.1.1 adds `cve_guests` and `audit_guests_with`.
- `hostile::resource_guests` (`hostbound audit --resource`,
  `wasm-hostile export <dir> --suite resource`): the host resource-isolation
  attacks of Yu et al. (USENIX Security 2025), one guest per attack of the
  paper's evaluation (sync, file-operation, read and write floods, disk and
  inode exhaustion, device reads, packet floods, thread spawning). hostbound
  contains all 9 under the default policy.
- `hostile::spec_guests` (`hostbound audit --spec`, `--suite spec`): every
  `assert_exhaustion` case of the WebAssembly spec test suite (Apache-2.0,
  vendored unmodified). hostbound contains all 7. The Scoreboard runs both
  suites under every runtime.
- `scoreboard/real_programs.py`: runs the WASI test suite's 72 prebuilt
  programs and two interpreters under the default policy and plain Wasmtime
  to count false positives (0 of 72; both interpreters need a larger
  policy). The Scoreboard workflow runs it.
- `hostbound run` gives the guest `argv[0]` (the module's file name) even
  without guest arguments, as Wasmtime does. Programs that check their
  argument count failed before.
- `SharedBudget` and `Sandbox::share_budget`: one byte budget for the runs
  of many sandboxes together, as a cgroup bounds processes. Runs that would
  exceed it stop with `Violation::SharedBudget`; every run returns what it
  held when it ends. Proved with the other budget invariants.
- Disk quotas for WASI preview 1 guests: `WasiPolicy::max_bytes_written`
  (default 64 MiB) and `max_files_created` (default 1,000) per run. Writes and
  creates past them fail with `EDQUOT`. Before this, a guest could write 1 GiB
  to a writable preopen within the 5 s timeout. Components are not covered
  yet. Whether a descriptor is a regular file is remembered until the
  descriptor table changes, so quota'd writes cost the same as Wasmtime's:
  asking on every write made 4 KiB writes to a file about twice as slow.
- Benchmarks `disk_write_1mib`, `hostcalls_100k_budget` (own against shared
  budget) and `run_empty` (in process against `run_isolated`).
- `hostile::audit_guests` runs any guest list through a sandbox; it replaces
  `audit_cves`.
- `Policy::clock_resolution_ns`: coarse, jittered WASI clocks against
  timing side channels. `hostile::timer_resolution` measures the finest timer
  a guest can build; `hostbound audit` prints it.
- `infer::Capabilities::integrity` and matching notes: whether a module makes
  indirect calls, exports its memory or keeps a stack in linear memory, the
  features that let memory bugs inside the guest change its output.
- Differential testing: `wasm-hostile generate` (`differential_guest` in
  the library) writes random, deterministic guests that mix memory and table
  growth, accesses at the edge of memory, indirect calls, traps and WASI
  calls. `scoreboard/differential.py` runs them under every runtime on PATH
  and reports any guest on which the runtimes disagree; the Scoreboard
  workflow runs 300 of them.
- MCP server (`hostbound mcp`):
  - `run_wasm` takes `grants`, to narrow the server's directories (optionally
    to read-only) and network grants for one call, and `seed`, to run
    deterministically.
  - Results mark guest output as untrusted (`provenance`).
  - With `--key`, every result carries a signed receipt (`hostbound
    verify`). A call with `seed` also returns a trace that `hostbound
    replay` repeats exactly.

- `Policy::instance_pool`: keep async stacks and instance slots for that
  many concurrent runs in a Wasmtime pooling allocator. Off by default
  (`0`). Slots are sized from the policy, so the policy's limits still bind
  first. A module whose declared memories or tables a slot cannot hold, a
  sandbox with custom host functions and components use per-run allocation
  as before. A run started while every slot is busy waits for one, before
  its timeout starts.
- `Policy::cpu_limit = CpuLimit::Epoch`: bound guest code by the timeout
  alone, through epoch interruption, instead of fuel. Cheaper on tight
  loops. Fuel is not counted (`fuel_consumed` is `0`), so it cannot be
  combined with `deterministic_seed`. `CpuLimit::Fuel` stays the default.
- `Policy::compiler = Compiler::Winch` (cargo feature `winch`): Wasmtime's
  baseline compiler, which compiles faster and runs slower.
- Compile workers build the same engine as the sandbox (stack limit, CPU
  limit and compiler), so `compile_isolated` works with every mode.

- Kani proofs (`src/proofs.rs`, `.github/workflows/kani.yml`) for four
  invariants:
  - the memory budget never exceeds its limit;
  - growth past a declared maximum is refused uncharged;
  - `Policy::validate` reports exactly the bad numeric fields;
  - MCP requests cannot raise the ceiling's limits.

  The same harnesses run as randomized tests under `cargo test`.

### Security

- Wasmtime 51.0.1 in the lockfiles, so the CLI binaries, the container image
  and the Python wheels build with the fixes for Wasmtime's 2026-12-04
  advisories. These include fuel amplification through Cranelift's loop
  optimisation (GHSA-pv4f-cfmc-gph7), host calls on lists of zero-sized types
  that cost no fuel (GHSA-fc7q-w4mv-833p), missing Spectre guards on
  `memory.copy` and `memory.fill` (GHSA-2w65-gj86-pqc2) and two Cranelift
  code-generation bugs (GHSA-wpp4-fx5c-2pjv, GHSA-grwg-pjfq-cww7).
- `wiggle` is required as `51` instead of `=51.0.0`. The exact pin held
  Wasmtime at 51.0.0 for every crate that depends on hostbound.
- serde_json 1.0.157 or later. Earlier versions can overflow the stack
  parsing untrusted input (RUSTSEC-2026-0650), which the MCP server does with
  every request, and skip validation of a `RawValue` read from a map
  (RUSTSEC-2026-0649).
- A new Audit workflow checks the shipped lockfiles against the RustSec
  database on every change and weekly.

### Fixed

- `memory.grow` and `table.grow` past the memory's or table's own declared
  maximum now return -1, as the spec says and other runtimes do. They used to
  stop the guest with a memory budget or table limit violation. Found by the
  differential guests.

### Changed

- Core modules are linked once at compile time (`InstancePre`), so each
  run skips resolving imports. Components already worked this way.
- WASI clocks step every 100 µs by default (`clock_resolution_ns`). Set it
  to `None` for the previous full-precision clocks.

### Changed

- The CLI is published to crates.io: `cargo install hostbound-cli`.

## [0.1.5]

Operating untrusted code at scale: a GitHub Action, record and replay,
signed run receipts, and network quotas with a connection log.

### Added

- `Sandbox::on_network`: a hook called for every socket address a component
  uses (bind, listen, accept, connect, send, receive) with the allowlist's
  decision. It can log the use and deny it.
- `NetworkGuard`, a ready-made hook: a total quota and a per-second rate
  limit on connects, accepts, sends and receives, plus a bounded log. The
  CLI has `run --net DEST`, `--net-max-uses`, `--net-per-second` and
  `--net-log`.
- `hostbound::receipt` (feature `receipts`): Ed25519-signed run receipts
  with digests of the module, policy, stdin and output, the outcome, fuel
  and peak memory. The CLI has `keygen`, `run --receipt FILE --key FILE`
  and `verify`.
- Record and replay: `hostbound run --record trace.json` runs in
  deterministic mode and writes a trace. `hostbound replay trace.json
  module.wasm` repeats the run and reports any difference.
- A GitHub Action (`uses: SohamWalam11/HostBound@v0.1.5`) for `diff`,
  `infer`, `audit` and `run`. A Binaries workflow attaches prebuilt CLI
  archives for Linux, macOS and Windows to each release, and the action
  downloads them.

## [0.1.4]

Tools for running code you did not write: an MCP server and Python bindings
for AI-agent sandboxes, least-privilege policy inference, and a containment
scoreboard across runtimes.

### Added

- `hostbound::infer`: reads a module's or component's imports without
  compiling it, classifies them (stdio, filesystem, network, host functions
  and so on), and builds the smallest policy that admits it. `infer::diff`
  compares two versions and reports new capabilities.
- `hostbound infer <module>` prints that policy as TOML, with notes on what
  still needs a decision. `hostbound diff <old> <new>` exits 1 when the new
  version gains a sensitive capability.
- `hostbound mcp`: a Model Context Protocol server with `run_wasm` and
  `inspect_wasm` tools. Its policy is a ceiling: a request can lower limits
  but not raise them or add grants. Modules compile in a worker process.
- Python bindings (`pip install hostbound`): `run`, `inspect` and
  `default_policy`. Wheels for Linux, macOS and Windows, built and tested in
  CI and published to PyPI on release tags.
- A containment scoreboard (`scoreboard/`, Scoreboard workflow) that runs the
  22 hostile guests under hostbound, Wasmtime, Wasmer, WasmEdge and wazero
  with the same limits.
- The CLI accepts `.wat` text files as well as `.wasm`.

## [0.1.3]

### Added

- A `hostbound` command-line tool (`cli/`, not published to crates.io):
  `hostbound run <module.wasm>`, `hostbound audit` and `hostbound policy`.
  A container image is built from it at `ghcr.io/sohamwalam11/hostbound`.

### Fixed

- A program that made a blocking run could hang when its thread exited.
  This happened after a guest was stopped during a host call: the thread's
  runtime waited for the host call to finish. The runtime now shuts down
  without waiting.

## [0.1.2]

Faster runs and compiles. Measured on a GitHub-hosted Linux runner against
0.1.1 in the same job: tight loops 21% faster, compiling 25%, host calls 15%,
component runs 14%, startup 11%.

### Changed

- Engines no longer use epoch interruption. Guest code yields to Tokio every
  100k fuel units (`fuel_async_yield_interval`), and `tokio::time::timeout`
  enforces the wall-clock limit at those yields. This removes the second
  check from every loop and the epoch ticker thread. Timeout behavior is
  unchanged: the existing tests (an infinite loop with unlimited fuel, bulk
  operations, a sleeping component) pass.
- Blocking `run` and `run_component` reuse one current-thread Tokio runtime
  per thread instead of building one per call.
- `GuestComponent` keeps the component pre-linked against WASI
  (`CommandPre`), so `run_component` does not link it again.
- `compile_component` now rejects a component that does not export
  `wasi:cli/run`, instead of failing at run time.

### Added

- `CompileWorker` and `Sandbox::compile_isolated_with`: an opt-in compile
  worker process kept alive across compiles (0.44 ms per compile on Linux,
  against 5.39 ms for a fresh process). It is replaced after `max_compiles`,
  a missed deadline, or an exit. See its docs for the trade-off when modules
  come from sources that don't trust each other.
- Benchmarks `compile_isolated/reused_worker` and `startup_breakdown`.
- `bench.yml`: `baseline` (A/B against another ref in one job) and `filter`
  inputs.

## [0.1.1]

No library changes. Documentation and benchmarks only.

### Fixed

- README: the advisory list named CVE-2026-119134, which matches no Wasmtime
  advisory. It now cites GHSA-q554-3cjc-rx7p (no CVE assigned), and links
  every advisory by its GHSA ID.
- `Cargo.lock`: yanked `pin-project-lite` 0.2.18 and `serde` 1.0.229 updated
  to 0.2.19 and 1.0.230.

### Added

- Benchmark `overhead`: WASI 0.2 component instantiate + run against plain
  Wasmtime, and `compile_isolated` against in-process `compile`.
- `compare --timing` prints mean, p50, p95 and p99 per call.
- `.github/workflows/bench.yml`: a manual Linux benchmark run. The README now
  has Linux tables beside the Windows ones, and says how the numbers were
  taken.

## [0.1.0]

First release. Supports Wasmtime 51, WASI preview 1 modules, and WASI 0.2
`wasi:cli/command` components.

### Added

- `Policy`, with strict defaults and `validate()` that reports every problem.
- `Sandbox`, for core modules (`compile` / `run`) and components
  (`compile_component` / `run_component`). It provides:
  - fuel, plus a wall-clock timeout that also cancels WASI host calls that
    are waiting
  - one shared byte budget (`HostBudget`) for memory growth, table growth
    and host-function charges
  - an import allowlist, checked before instantiation
  - a module size cap
  - tight WASI host-side limits: resource table, hostcall fuel, random size,
    I/O size and component handles
- `WasiPolicy::network`: destination grants (address or CIDR, optional port)
  for components. Without grants, TCP, UDP and name lookup are disabled at
  run time (`wasi:sockets` still links, as toolchains import it).
- `Policy::deterministic_seed`: seeded virtual clocks and random numbers, for
  reproducible runs.
- `Sandbox::compile_isolated` and `compile_worker`: compile in a worker
  process with a deadline (`Violation::CompileTimeout`).
- `read_guest_bytes` for host functions.
- `hostile`: re-exports the new `wasm-hostile` crate (22 attack guests,
  runtime-independent `audit_with`, `wasm-hostile export` CLI). hostbound adds
  `audit`, `observe` and `stop`.
- Tests:
  - randomized `wasm-smith` guests
  - WASI 0.2 component fixtures (`tests/component-guests`)
  - bulk-operation measurements (wasmtime#14047)
- Examples `plugin_host` and `audit_baseline`. Benchmark `overhead`.
  Comparison harness `compare/` (Extism, boxwren).
