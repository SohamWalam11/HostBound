# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses semantic versioning as described in `CONTRIBUTING.md`.

## [Unreleased]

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
