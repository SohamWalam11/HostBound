# Real programs under hostbound's defaults

Produced by `scoreboard/real_programs.py` on Windows 11 (Intel Core 5 120U) with a release build of
hostbound-cli (this branch) and Wasmtime 51.0.0. WASI test suite at
`prod/testsuite-base` de056c60895ff589996da758c91200cda41feebe; interpreters from
vmware-labs/webassembly-language-runtimes (python-3.12.0.wasm, ruby-3.2.2-slim.wasm; SHA-256 in
`.github/workflows/scoreboard.yml`). The five programs that fail under both runtimes create
symlinks, which need a Windows privilege this account does not have. Before this branch, hostbound's CLI
gave a guest no argv[0] when it had no arguments; `assemblyscript/args_sizes_get-no-arguments`
found it, and it is fixed. Wasmtime's CLI caches compiled code between runs, so its times for the
interpreters exclude compiling; hostbound's include it.

72 programs of the WASI test suite (wasm32-wasip1), hostbound's default policy against plain Wasmtime.

| | Programs |
|---|---|
| Pass under both | 67 |
| **Fail only under hostbound (false positives)** | **0** |
| Pass only under hostbound | 0 |
| Fail under both | 5 |

### Fail under both

| Program | hostbound | Wasmtime |
|---|---|---|
| `rust/nofollow_errors` | exit 126, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/nofollow_errors.rs:10:53:` | exit 3, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/nofollow_errors.rs:10:53:` |
| `rust/path_exists` | exit 126, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/path_exists.rs:31:56:` | exit 3, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/path_exists.rs:31:56:` |
| `rust/readlink` | exit 126, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/readlink.rs:10:53:` | exit 3, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/readlink.rs:10:53:` |
| `rust/symlink_create` | exit 126, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/symlink_create.rs:12:53:` | exit 3, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/symlink_create.rs:12:53:` |
| `rust/symlink_filestat` | exit 126, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/symlink_filestat.rs:34:51:` | exit 3, expected 0: `thread 'main' (1) panicked at tests/rust/wasm32-wasip1/src/bin/symlink_filestat.rs:34:51:` |

### Applications

| Application | Module | Wasmtime | hostbound defaults | Raised to pass |
|---|---|---|---|---|
| python-3.12 | 25.1 MiB | pass (2.704 s) | refused | `max_module_bytes = 67108864`, `fuel = 50000000000` |
| ruby-3.2-slim | 7.9 MiB | pass (0.117 s) | refused | `memory_budget_bytes = 536870912` |
