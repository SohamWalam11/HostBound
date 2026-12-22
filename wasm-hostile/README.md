# wasm-hostile

22 hostile WebAssembly guests that check whether a Wasm embedding contains them. Each guest
attacks the host in one known way and lists the outcomes that count as *contained*. The crate
does not depend on any runtime: you plug in your embedder.

| Attack | Guests |
|---|---|
| CPU | infinite loop, loop in a start function |
| Stack | unbounded recursion |
| Memory and tables | grow floods, huge initial sizes |
| Host-side allocation ([GHSA-852m-cvvp-9p4w]) | 32 MiB host copy, 32 MiB `random_get`, handle flood |
| Blocking | `poll_oneoff` sleep for an hour inside a host call |
| Capabilities | undeclared imports, imported memory, `wasi_unstable`, `..` and absolute path escapes, `sock_accept` |
| Input | malformed binary, 20 MiB module |
| Traps | `unreachable`, out-of-bounds load |

## From Rust

```rust
use std::time::Duration;
use wasm_hostile::{audit_with, Observed, Stop};

let report = audit_with(Duration::from_secs(5), |guest| {
    match my_embedder::run(&guest.bytes()) {          // your runtime here
        Ok(code) => Observed::Exit(code),
        Err(MyError::OutOfFuel) => Observed::Violation(Stop::FuelExhausted),
        Err(MyError::Timeout) => Observed::Violation(Stop::Timeout),
        Err(MyError::Trap) => Observed::Trap,
        Err(e) => Observed::Other(e.to_string()),
    }
});
println!("{report}");
assert!(report.passed());
```

A guest fails if your closure panics, returns an outcome not in its list, or takes longer than
the time you allow. Refusing a guest's imports always counts as contained. A process abort
cannot be caught in-process, so run the audit as its own test binary.

## From any language

```text
cargo install wasm-hostile
wasm-hostile export ./hostile
```

This writes `<id>.wasm` for every guest and a `manifest.json` describing each one:

```json
{ "id": "random-get-huge", "file": "random-get-huge.wasm", "uses_wasi": true, "entry": "_start",
  "threat": "asks the host to generate 32 MiB of random bytes at once (GHSA-852m-cvvp-9p4w)",
  "contained": [{ "exit": 0 }, { "stop": "hostcall-too-large" }, { "stop": "memory-limit" }, "trap"] }
```

Run each guest's `entry` export with empty stdin, and compare your embedder's outcome with
`contained`.

## More suites

Three more suites are kept apart from the main 22, so results for the main suite stay
comparable across versions. Run them with `audit_guests_with(suite, ..)` in Rust, or with
`wasm-hostile export <dir> --suite cves|resource|spec`.

| Suite | Guests | What they are |
|---|---|---|
| `cve_guests()` | 24 | One guest per published runtime advisory, each reproducing its trigger |
| `resource_guests()` | 9 | The host resource-isolation attacks of Yu et al. (USENIX Security 2025) |
| `spec_guests()` | 7 | Every `assert_exhaustion` case of the WebAssembly spec test suite |

The advisory guests cover:

- **Wasmtime memory safety and confinement:** CVE-2023-26489, CVE-2024-51745, CVE-2025-53901
  and GHSA-f2pq-268w-886c.
- **The resource-exhaustion class of [GHSA-852m-cvvp-9p4w] (CVE-2026-27204):** amplified
  iovecs, a 16 MiB path, a 4 GiB `fd_readdir` length, and the `fd_renumber` descriptor leak
  (CVE-2026-54786). Also 64-bit table growth (CVE-2026-44216), component handle floods
  (GHSA-q554-3cjc-rx7p), stdout `write-zeroes` (CVE-2026-115381) and empty stream writes
  (GHSA-5m8g-xhq4-4h93).
- **Fuel and time bypasses:** `poll_oneoff` in WASI preview 1 and 0 (CVE-2026-115380),
  `call_ref` in `try_table` (CVE-2026-115390), loop-invariant code motion (GHSA-pv4f-cfmc-gph7)
  and interrupted bulk memory (CVE-2026-104855).
- **The same primitives reported against other runtimes:**
  - Wasmer: `random_get` and `poll_oneoff` allocations (GHSA-p7h3-r7cm-8wrm,
    GHSA-xprp-5pr8-379j).
  - WAMR: a `memory.fill` hang (CVE-2025-58749).
  - WasmEdge: an iovec wrap (CVE-2025-69261), a null `ref.cast` (CVE-2026-88612) and a `..`
    symlink (GHSA-6376-4g4v-95wh).

The WASI guests attack through a preopened directory as fd 3; give them an empty scratch
directory. Three advisory guests are WASI 0.2 components rather than core modules.
`HostileGuest::is_component` tells them apart, and the manifest marks them with
`"component": true` and `"entry": "wasi:cli/run"`. An embedder without component support may
report them as import-denied.

## Differential guests

```text
wasm-hostile generate ./diff --seed 0 --count 300
```

writes random guests (`diff-<seed>.wasm` and a `manifest.json`) for differential testing of
runtimes. Each one mixes memory and table growth, loads, stores and bulk operations at the edge of
memory, indirect calls and WASI calls, and prints a hash of every result. A guest is fully
determined by its seed and stays inside any runtime's default limits, so correct runtimes agree on
whether it exits 0 or traps, and on its stdout. Run `_start` with an empty directory preopened as
fd 3. In Rust: `wasm_hostile::differential_guest(seed)` returns the WAT.

## Results so far

Measured with [hostbound]'s comparison harness (Wasmtime 51, Windows 11):

| Embedder | Contained |
|---|---|
| Hand-written Wasmtime embedding (fuel, epochs, `StoreLimits`, default WASI limits) | 16 / 22 |
| Extism 1.41.0 | 16 / 22 |
| boxwren 0.2.5 | 16 / 22 |
| hostbound 0.1.0 | 22 / 22 |

## License

MIT OR Apache-2.0.

[GHSA-852m-cvvp-9p4w]: https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-852m-cvvp-9p4w
[hostbound]: https://crates.io/crates/hostbound
