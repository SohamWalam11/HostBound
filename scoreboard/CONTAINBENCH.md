# ContainBench

A containment benchmark for WebAssembly runtimes: it scores how far past
its configured limits each runtime lets a hostile guest go, not only whether
the guest was stopped. No published benchmark compares containment across
runtimes. Wasm fuzzers (Waltzz, RGFuzz, WASIT, DrWASI, WarpGen) check
results and speed, and Yu et al. (USENIX Security 2025) cover two runtimes.

## Metrics

- **Contained**: the Scoreboard's verdict (`run.py`, `judge`).
- **Overshoot** (in `run.py`, `overshoot`): each limit's observed use as a
  multiple of the limit.
  - *time*: wall clock over the timeout. Above 1 means the runtime let the
    guest run past its time limit or was slow to stop it (cancellation
    latency).
  - *memory*: peak RSS above the runtime's own baseline (its control run)
    over the guest memory limit.
  - *disk*: bytes left in the preopen over the disk limit.

## Done

- The Scoreboard suites: `wasm-hostile`'s own guests, the CVE and advisory
  guests, Yu et al.'s attacks and the spec suite's exhaustion cases, run
  under Wasmtime, Wasmer, WasmEdge, wazero and hostbound.
- The overshoot ratios above, per guest in `results.json` and as worst and
  median per runtime in `SCOREBOARD.md`.

## Next

1. **Victim impact.** Run a co-located victim (fio for disk, iperf3 for
   network, a CPU loop) next to each guest and report the victim's
   slowdown, as Yu et al. did for two runtimes.
2. **Generated guests with a cost oracle.** WASIT-style chains of dependent
   WASI calls, judged by the overshoot ratios instead of crashes, ranked by
   how differently runtimes treat them (WarpGen's distinguishability).
3. **WASI 0.3 guests.** Pending-subtask floods, zero-length stream writes in
   a loop, cancel storms. hostbound refuses component-model async today, so
   these score the other runtimes and hostbound's refusal.
4. **Versioned releases** of the guests and the harness, so results from
   different months compare.
