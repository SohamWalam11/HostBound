//! Overhead of `hostbound` against plain Wasmtime.
//!
//! Baseline = Wasmtime with default `Config` (no fuel, no epochs, no
//! limiter), sync instantiate + call. Same modules, same machine.
//!
//! ```text
//! cargo bench --bench overhead
//! ```

use criterion::{Criterion, criterion_group, criterion_main};
use hostbound::wasmtime::{self, Caller, Engine, Linker, Module, Store};
use hostbound::{Policy, Sandbox, SandboxState};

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

    let mut sandbox = Sandbox::<u64>::new(policy()).unwrap();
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
        g.finish();
    }

    let mut g = c.benchmark_group("compile_check");
    g.bench_function("wasmtime_module_new", |b| {
        b.iter(|| Module::new(&engine, COMPUTE).unwrap())
    });
    g.bench_function("hostbound_compile", |b| {
        b.iter(|| sandbox.compile(COMPUTE.as_bytes()).unwrap())
    });
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
