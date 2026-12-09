# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses semantic versioning as described in `CONTRIBUTING.md`.

## [Unreleased]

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
