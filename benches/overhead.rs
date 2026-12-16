//! Overhead of `hostbound` against plain Wasmtime.
//!
//! Baseline = Wasmtime with default `Config` (no fuel, no epochs, no
//! limiter), sync instantiate + call. Same modules, same machine.
//!
//! ```text
//! cargo bench --bench overhead
//! ```
//!
//! The bench binary is also its own compile worker for `compile_isolated`.

use std::time::Duration;

use criterion::{Criterion, criterion_group};
use hostbound::wasmtime::{self, Caller, Engine, Linker, Module, Store};
use hostbound::{Policy, Sandbox, SandboxState};
use wasmtime::component::{Component, ResourceTable};
use wasmtime_wasi::p2::bindings::sync::Command;
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

const EMPTY: &str = r#"(module (func (export "_start")))"#;

/// Sums 0..10_000_000 in a loop.
const COMPUTE: &str = r#"(module (func (export "_start") (local $i i32) (local $s i64)
  (loop $l
    (local.set $s (i64.add (local.get $s) (i64.extend_i32_u (local.get $i))))
    (local.set $i (i32.add (local.get $i) (i32.const 1)))
    (br_if $l (i32.lt_u (local.get $i) (i32.const 10000000))))))"#;

/// Calls `env.tick` 100_000 times.
const HOSTCALLS: &str = r#"(module (import "env" "tick" (func $t))
  (func (export "_start") (local $i i32)
    (loop $l (call $t)
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 100000))))))"#;

fn raw_run(engine: &Engine, linker: &Linker<u64>, module: &Module) {
    let mut store = Store::new(engine, 0u64);
    let instance = linker.instantiate(&mut store, module).unwrap();
    instance
        .get_typed_func::<(), ()>(&mut store, "_start")
        .unwrap()
        .call(&mut store, ())
        .unwrap();
}

fn policy() -> Policy {
    let mut p = Policy {
        fuel: u64::MAX / 2,
        timeout_ms: 60_000,
        ..Policy::default()
    };
    p.allow_host_import("env", "tick");
    p
}

fn bench(c: &mut Criterion) {
    let engine = Engine::default();
    let mut raw_linker: Linker<u64> = Linker::new(&engine);
    raw_linker
        .func_wrap("env", "tick", |mut c: Caller<'_, u64>| *c.data_mut() += 1)
        .unwrap();

    let with_tick = |mut sandbox: Sandbox<u64>| {
        sandbox
            .host_fn(
                "env",
                "tick",
                |mut c: Caller<'_, SandboxState<u64>>| -> wasmtime::Result<()> {
                    // Charge and release a byte so the budget path is measured.
                    c.data_mut().charge(1)?;
                    c.data_mut().release(1);
                    *c.data_mut().data_mut() += 1;
                    Ok(())
                },
            )
            .unwrap();
        sandbox
    };
    let sandbox = with_tick(Sandbox::new(policy()).unwrap());

    for (name, wat) in [
        ("startup", EMPTY),
        ("compute_10m_iters", COMPUTE),
        ("hostcalls_100k", HOSTCALLS),
    ] {
        let mut g = c.benchmark_group(name);
        let raw = Module::new(&engine, wat).unwrap();
        g.bench_function("wasmtime", |b| {
            b.iter(|| raw_run(&engine, &raw_linker, &raw))
        });
        let guarded = sandbox.compile(wat.as_bytes()).unwrap();
        g.bench_function("hostbound", |b| {
            b.iter(|| {
                let r = sandbox.run(&guarded, "_start", b"", 0).unwrap();
                assert!(matches!(r.outcome, hostbound::Outcome::Exited(0)));
            })
        });
        // The optional modes, on modules without host functions (a sandbox
        // with custom host functions does not use the pool).
        if name != "hostcalls_100k" {
            for (mode, p) in modes() {
                let s = Sandbox::<u64>::new(p).unwrap();
                let m = s.compile(wat.as_bytes()).unwrap();
                g.bench_function(mode, |b| {
                    b.iter(|| {
                        let r = s.run(&m, "_start", b"", 0).unwrap();
                        assert!(matches!(r.outcome, hostbound::Outcome::Exited(0)));
                    })
                });
            }
        }
        g.finish();
    }

    let mut g = c.benchmark_group("compile_check");
    g.bench_function("wasmtime_module_new", |b| {
        b.iter(|| Module::new(&engine, COMPUTE).unwrap())
    });
    g.bench_function("hostbound_compile", |b| {
        b.iter(|| sandbox.compile(COMPUTE.as_bytes()).unwrap())
    });
    #[cfg(feature = "winch")]
    {
        let winch = Sandbox::<u64>::new(Policy {
            compiler: hostbound::Compiler::Winch,
            ..policy()
        })
        .unwrap();
        g.bench_function("hostbound_compile_winch", |b| {
            b.iter(|| winch.compile(COMPUTE.as_bytes()).unwrap())
        });
    }
    g.finish();
}

/// `(bench id, policy)` for each optional speed mode.
fn modes() -> Vec<(&'static str, Policy)> {
    let pool = Policy {
        instance_pool: 4,
        ..policy()
    };
    let epoch = Policy {
        cpu_limit: hostbound::CpuLimit::Epoch,
        ..policy()
    };
    let both = Policy {
        instance_pool: 4,
        cpu_limit: hostbound::CpuLimit::Epoch,
        ..policy()
    };
    vec![
        ("hostbound_pool", pool),
        ("hostbound_epoch", epoch),
        ("hostbound_pool_epoch", both),
    ]
}

/// `tests/fixtures/components/echo.wasm`: upper-cases stdin, exits 3.
fn echo_component() -> Vec<u8> {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/components/echo.wasm"
    );
    std::fs::read(p).unwrap()
}

struct RawWasi {
    ctx: WasiCtx,
    table: ResourceTable,
}

impl WasiView for RawWasi {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.ctx,
            table: &mut self.table,
        }
    }
}

/// Plain Wasmtime: sync WASI 0.2 linker, no limits.
fn raw_component_run(
    engine: &Engine,
    linker: &wasmtime::component::Linker<RawWasi>,
    component: &Component,
) {
    let ctx = WasiCtx::builder()
        .stdin(MemoryInputPipe::new(&b"hello"[..]))
        .stdout(MemoryOutputPipe::new(4096))
        .stderr(MemoryOutputPipe::new(4096))
        .args(&["echo", "a"])
        .build();
    let state = RawWasi {
        ctx,
        table: ResourceTable::new(),
    };
    let mut store = Store::new(engine, state);
    let command = Command::instantiate(&mut store, component, linker).unwrap();
    // The guest exits with code 3, which surfaces as an error here.
    let _ = command.wasi_cli_run().call_run(&mut store);
}

/// Component instantiation + run, and out-of-process compilation.
fn bench_components_and_isolation(c: &mut Criterion) {
    let bytes = echo_component();

    let engine = Engine::default();
    let mut raw_linker = wasmtime::component::Linker::new(&engine);
    wasmtime_wasi::p2::add_to_linker_sync(&mut raw_linker).unwrap();
    let raw = Component::new(&engine, &bytes).unwrap();

    let mut p = Policy {
        timeout_ms: 60_000,
        ..Policy::default()
    };
    p.enable_wasi().args = vec!["echo".into(), "a".into()];
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let guarded = sandbox.compile_component(&bytes).unwrap();

    let mut g = c.benchmark_group("component_run");
    g.bench_function("wasmtime", |b| {
        b.iter(|| raw_component_run(&engine, &raw_linker, &raw))
    });
    g.bench_function("hostbound", |b| {
        b.iter(|| {
            let r = sandbox.run_component(&guarded, b"hello", ()).unwrap();
            assert!(matches!(r.outcome, hostbound::Outcome::Exited(3)));
        })
    });
    g.finish();

    // Same small module both ways; the difference is the worker process
    // (spawn, pipe the bytes in, read the artifact back, deserialize).
    let wasm = wat::parse_str(COMPUTE).unwrap();
    let exe = std::env::current_exe().unwrap();
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let mut g = c.benchmark_group("compile_isolated");
    g.sample_size(20);
    g.bench_function("in_process", |b| b.iter(|| sandbox.compile(&wasm).unwrap()));
    g.bench_function("worker_process", |b| {
        b.iter(|| {
            sandbox
                .compile_isolated(&wasm, &exe, Duration::from_secs(30))
                .unwrap()
        })
    });
    let pool = hostbound::CompileWorker::new(&exe, u32::MAX);
    g.bench_function("reused_worker", |b| {
        b.iter(|| {
            sandbox
                .compile_isolated_with(&wasm, &pool, Duration::from_secs(30))
                .unwrap()
        })
    });
    g.finish();
}

/// Where `startup/hostbound`'s time goes: each step adds one thing hostbound
/// does on top of the plain sync run in `startup/wasmtime`.
fn bench_startup_breakdown(c: &mut Criterion) {
    use wasmtime::Config;
    use wasmtime_wasi::WasiCtxBuilder;
    use wasmtime_wasi::p1::WasiP1Ctx;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let mut g = c.benchmark_group("startup_breakdown");

    // 1. Async instantiate + call (fiber stacks), default config.
    let engine = Engine::default();
    let linker: Linker<()> = Linker::new(&engine);
    let module = Module::new(&engine, EMPTY).unwrap();
    g.bench_function("1_async", |b| {
        b.iter(|| {
            rt.block_on(async {
                let mut store = Store::new(&engine, ());
                let i = linker.instantiate_async(&mut store, &module).await.unwrap();
                let f = i.get_typed_func::<(), ()>(&mut store, "_start").unwrap();
                f.call_async(&mut store, ()).await.unwrap();
            })
        })
    });

    // 2. + hostbound's engine config: fuel, 2 MiB async stacks.
    let mut config = Config::new();
    config
        .consume_fuel(true)
        .max_wasm_stack(512 * 1024)
        .async_stack_size(512 * 1024 + 1536 * 1024);
    let engine = Engine::new(&config).unwrap();
    let linker: Linker<()> = Linker::new(&engine);
    let module = Module::new(&engine, EMPTY).unwrap();
    g.bench_function("2_fuel_stack", |b| {
        b.iter(|| {
            rt.block_on(async {
                let mut store = Store::new(&engine, ());
                store.set_fuel(u64::MAX / 2).unwrap();
                store.fuel_async_yield_interval(Some(100_000)).unwrap();
                let i = linker.instantiate_async(&mut store, &module).await.unwrap();
                let f = i.get_typed_func::<(), ()>(&mut store, "_start").unwrap();
                f.call_async(&mut store, ()).await.unwrap();
            })
        })
    });

    // 3. + a timeout around the run.
    g.bench_function("3_timeout", |b| {
        b.iter(|| {
            rt.block_on(async {
                let mut store = Store::new(&engine, ());
                store.set_fuel(u64::MAX / 2).unwrap();
                store.fuel_async_yield_interval(Some(100_000)).unwrap();
                let run = async {
                    let i = linker.instantiate_async(&mut store, &module).await.unwrap();
                    let f = i.get_typed_func::<(), ()>(&mut store, "_start").unwrap();
                    f.call_async(&mut store, ()).await.unwrap();
                };
                tokio::time::timeout(Duration::from_secs(60), run)
                    .await
                    .unwrap();
            })
        })
    });

    // 4. + a WASI p1 context with memory pipes, as store data.
    let wlinker: Linker<WasiP1Ctx> = Linker::new(&engine);
    g.bench_function("4_wasi_ctx", |b| {
        b.iter(|| {
            rt.block_on(async {
                let ctx = WasiCtxBuilder::new()
                    .stdin(MemoryInputPipe::new(Vec::new()))
                    .stdout(MemoryOutputPipe::new(1 << 20))
                    .stderr(MemoryOutputPipe::new(1 << 20))
                    .build_p1();
                let mut store = Store::new(&engine, ctx);
                store.set_fuel(u64::MAX / 2).unwrap();
                store.fuel_async_yield_interval(Some(100_000)).unwrap();
                let run = async {
                    let i = wlinker
                        .instantiate_async(&mut store, &module)
                        .await
                        .unwrap();
                    let f = i.get_typed_func::<(), ()>(&mut store, "_start").unwrap();
                    f.call_async(&mut store, ()).await.unwrap();
                };
                tokio::time::timeout(Duration::from_secs(60), run)
                    .await
                    .unwrap();
            })
        })
    });
    g.finish();
}

/// Opens `out.bin` in the preopen and writes 1 MiB to it in 256 `fd_write`
/// calls of 4 KiB, the path the disk quota wraps.
const DISK_WRITES: &str = r#"(module
  (import "wasi_snapshot_preview1" "path_open"
    (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write"
    (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "out.bin")
  (func (export "_start") (local $fd i32) (local $i i32)
    ;; O_CREAT | O_TRUNC
    (if (call $open (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 7) (i32.const 9)
          (i64.const 0x1fffffff) (i64.const 0x1fffffff) (i32.const 0) (i32.const 16))
      (then unreachable))
    (local.set $fd (i32.load (i32.const 16)))
    (i32.store (i32.const 32) (i32.const 4096))
    (i32.store (i32.const 36) (i32.const 4096))
    (loop $l
      (if (call $write (local.get $fd) (i32.const 32) (i32.const 1) (i32.const 40))
        (then unreachable))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 256))))
    (drop (call $close (local.get $fd)))))"#;

/// What the 0.1.6 additions cost: disk quotas on file writes, a budget shared
/// across sandboxes on every charge, and a run in a confined worker process.
fn bench_containment_additions(c: &mut Criterion) {
    let dir = std::env::temp_dir().join(format!("hostbound-bench-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Disk writes: plain Wasmtime (sync WASI p1, no limits) against hostbound,
    // whose p1 file writes go through the quota wrappers.
    let engine = Engine::default();
    let mut raw_linker: Linker<wasmtime_wasi::p1::WasiP1Ctx> = Linker::new(&engine);
    wasmtime_wasi::p1::add_to_linker_sync(&mut raw_linker, |s| s).unwrap();
    let raw = Module::new(&engine, DISK_WRITES).unwrap();
    let raw_write = || {
        let ctx = WasiCtxBuilder::new()
            .preopened_dir(&dir, ".", FsPerms::ReadWrite)
            .unwrap()
            .build_p1();
        let mut store = Store::new(&engine, ctx);
        let instance = raw_linker.instantiate(&mut store, &raw).unwrap();
        instance
            .get_typed_func::<(), ()>(&mut store, "_start")
            .unwrap()
            .call(&mut store, ())
            .unwrap();
    };
    let mut p = Policy {
        timeout_ms: 60_000,
        ..Policy::default()
    };
    p.enable_wasi().preopens.push(hostbound::Preopen {
        host_path: dir.clone(),
        guest_path: ".".into(),
        read_only: false,
    });
    let sandbox: Sandbox = Sandbox::new(p).unwrap();
    let guarded = sandbox.compile(DISK_WRITES.as_bytes()).unwrap();
    let quota_write = || {
        let r = sandbox.run(&guarded, "_start", b"", ()).unwrap();
        assert!(matches!(r.outcome, hostbound::Outcome::Exited(0)), "{r:?}");
    };
    raw_write();
    assert_eq!(
        std::fs::metadata(dir.join("out.bin")).unwrap().len(),
        1 << 20
    );
    quota_write();
    assert_eq!(
        std::fs::metadata(dir.join("out.bin")).unwrap().len(),
        1 << 20
    );
    // The same with Wasmtime's async WASI, which hostbound links so that its
    // timeout can cancel a waiting call. Separates that cost from the quota's.
    let mut async_linker: Linker<wasmtime_wasi::p1::WasiP1Ctx> = Linker::new(&engine);
    wasmtime_wasi::p1::add_to_linker_async(&mut async_linker, |s| s).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let async_write = || {
        rt.block_on(async {
            let ctx = WasiCtxBuilder::new()
                .preopened_dir(&dir, ".", FsPerms::ReadWrite)
                .unwrap()
                .build_p1();
            let mut store = Store::new(&engine, ctx);
            let i = async_linker
                .instantiate_async(&mut store, &raw)
                .await
                .unwrap();
            let f = i.get_typed_func::<(), ()>(&mut store, "_start").unwrap();
            f.call_async(&mut store, ()).await.unwrap();
        })
    };
    async_write();
    let mut g = c.benchmark_group("disk_write_1mib");
    g.bench_function("wasmtime", |b| b.iter(raw_write));
    g.bench_function("wasmtime_async", |b| b.iter(async_write));
    g.bench_function("hostbound_quota", |b| b.iter(quota_write));
    g.finish();

    // A shared budget adds an atomic compare-and-swap to every charge and
    // release; the guest charges and releases one byte per host call.
    let tick = |mut sandbox: Sandbox<u64>| {
        sandbox
            .host_fn(
                "env",
                "tick",
                |mut c: Caller<'_, SandboxState<u64>>| -> wasmtime::Result<()> {
                    c.data_mut().charge(1)?;
                    c.data_mut().release(1);
                    Ok(())
                },
            )
            .unwrap();
        sandbox
    };
    let own = tick(Sandbox::new(policy()).unwrap());
    let mut shared = Sandbox::new(policy()).unwrap();
    shared.share_budget(hostbound::SharedBudget::new(1 << 30));
    let shared = tick(shared);
    let mut g = c.benchmark_group("hostcalls_100k_budget");
    for (name, sandbox) in [("own_budget", &own), ("shared_budget", &shared)] {
        let module = sandbox.compile(HOSTCALLS.as_bytes()).unwrap();
        g.bench_function(name, |b| {
            b.iter(|| {
                let r = sandbox.run(&module, "_start", b"", 0).unwrap();
                assert!(matches!(r.outcome, hostbound::Outcome::Exited(0)));
            })
        });
    }
    g.finish();

    // A whole run in a confined worker: start the process, confine it,
    // compile, run, report back. Against compiling and running in process.
    let exe = std::env::current_exe().unwrap();
    let sandbox: Sandbox = Sandbox::new(Policy::default()).unwrap();
    let wasm = wat::parse_str(EMPTY).unwrap();
    let mut g = c.benchmark_group("run_empty");
    g.sample_size(20);
    g.bench_function("in_process_compile_and_run", |b| {
        b.iter(|| {
            let m = sandbox.compile(&wasm).unwrap();
            let r = sandbox.run(&m, "_start", b"", ()).unwrap();
            assert!(matches!(r.outcome, hostbound::Outcome::Exited(0)));
        })
    });
    g.bench_function("run_isolated", |b| {
        b.iter(|| {
            let r = sandbox
                .run_isolated(&wasm, "_start", b"", &exe, Duration::from_secs(30))
                .unwrap();
            assert!(
                matches!(r.outcome, hostbound::IsolatedOutcome::Exited(0)),
                "{r:?}"
            );
        })
    });
    // The same with workers started ahead of time. Runs follow each other
    // back to back, so a run finds a waiting worker only if the background
    // refill kept up.
    let workers = hostbound::RunWorkers::new(&exe, 8).unwrap();
    g.bench_function("run_isolated_with", |b| {
        b.iter(|| {
            let r = sandbox
                .run_isolated_with(&wasm, "_start", b"", &workers, Duration::from_secs(30))
                .unwrap();
            assert!(
                matches!(r.outcome, hostbound::IsolatedOutcome::Exited(0)),
                "{r:?}"
            );
        })
    });
    g.finish();
    let _ = std::fs::remove_dir_all(&dir);
}

criterion_group!(
    benches,
    bench,
    bench_components_and_isolation,
    bench_startup_breakdown,
    bench_containment_additions
);

fn main() {
    // Returns at once unless this process was started as a compile worker.
    hostbound::compile_worker();
    benches();
    Criterion::default().configure_from_args().final_summary();
}
