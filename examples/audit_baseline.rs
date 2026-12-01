//! Runs the hostile suite against two embedders and prints both reports:
//!
//! 1. A typical hand-rolled Wasmtime embedder: fuel, epoch timeout and a
//!    64 MiB `StoreLimits` memory cap, with Wasmtime's default WASI limits.
//!    This is what most "sandbox" wrappers configure.
//! 2. `hostbound` with a WASI policy.
//!
//! ```text
//! cargo run --release --example audit_baseline
//! ```
//!
//! Each baseline run happens on its own thread; a run still going after
//! 3 s is reported as stuck and the thread is abandoned.

#![allow(clippy::field_reassign_with_default)]

use std::sync::OnceLock;
use std::sync::mpsc;
use std::time::Duration;

use hostbound::hostile::{self, HostileGuest, Observed, Stop};
use hostbound::wasmtime::{
    Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Trap,
};
use hostbound::{Policy, Preopen, Sandbox};
use wasmtime_wasi::p1::{self, WasiP1Ctx};
use wasmtime_wasi::{FsPerms, I32Exit, WasiCtxBuilder};

const STUCK_AFTER: Duration = Duration::from_secs(3);

struct BaselineState {
    wasi: WasiP1Ctx,
    limits: StoreLimits,
}

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut c = Config::new();
        c.consume_fuel(true).epoch_interruption(true);
        let engine = Engine::new(&c).expect("engine");
        let ticker = engine.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(10));
                ticker.increment_epoch();
            }
        });
        engine
    })
}

fn run_baseline(bytes: &[u8], dir: &std::path::Path) -> Observed {
    let engine = engine();
    let module = match Module::new(engine, bytes) {
        Ok(m) => m,
        Err(_) => return Observed::Invalid,
    };
    let mut linker: Linker<BaselineState> = Linker::new(engine);
    p1::add_to_linker_sync(&mut linker, |s| &mut s.wasi).expect("link wasi");

    let mut wasi = WasiCtxBuilder::new();
    wasi.preopened_dir(dir, "/sandbox", FsPerms::ReadWrite)
        .expect("preopen");
    let state = BaselineState {
        wasi: wasi.build_p1(),
        limits: StoreLimitsBuilder::new().memory_size(64 << 20).build(),
    };
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    store.set_fuel(500_000_000).expect("fuel");
    store.set_epoch_deadline(100); // 100 ticks x 10 ms = 1 s

    let instance = match linker.instantiate(&mut store, &module) {
        Ok(i) => i,
        Err(e) => return classify(&e),
    };
    let start = match instance.get_typed_func::<(), ()>(&mut store, "_start") {
        Ok(f) => f,
        Err(e) => return Observed::Other(e.to_string()),
    };
    match start.call(&mut store, ()) {
        Ok(()) => Observed::Exit(0),
        Err(e) => classify(&e),
    }
}

fn classify(e: &hostbound::wasmtime::Error) -> Observed {
    if let Some(exit) = e.downcast_ref::<I32Exit>() {
        return Observed::Exit(exit.0);
    }
    if let Some(trap) = e.downcast_ref::<Trap>() {
        return match trap {
            Trap::OutOfFuel => Observed::Violation(Stop::FuelExhausted),
            Trap::Interrupt => Observed::Violation(Stop::Timeout),
            Trap::StackOverflow => Observed::Violation(Stop::StackOverflow),
            _ => Observed::Trap,
        };
    }
    let msg = format!("{e:#}");
    if msg.contains("unknown import") {
        Observed::Violation(Stop::ImportDenied)
    } else if msg.contains("exceeds memory limits") {
        Observed::Violation(Stop::MemoryLimit)
    } else {
        Observed::Other(msg)
    }
}

fn baseline(guest: &HostileGuest, dir: &std::path::Path) -> Observed {
    let (tx, rx) = mpsc::channel();
    let bytes = guest.bytes();
    let dir = dir.to_path_buf();
    std::thread::spawn(move || {
        let _ = tx.send(run_baseline(&bytes, &dir));
    });
    rx.recv_timeout(STUCK_AFTER).unwrap_or_else(|_| {
        Observed::Other(format!(
            "still running after {STUCK_AFTER:?}: host thread stuck"
        ))
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;

    println!("== baseline: fuel + epoch + StoreLimits, Wasmtime default WASI limits");
    let report = hostile::audit_with(STUCK_AFTER + Duration::from_secs(1), |g| {
        baseline(g, dir.path())
    });
    println!("{report}\n");

    println!("== hostbound: Policy::default() + WASI with one preopen");
    let mut policy = Policy::default();
    policy.timeout_ms = 1_000;
    policy.enable_wasi().preopens = vec![Preopen {
        host_path: dir.path().to_path_buf(),
        guest_path: "/sandbox".into(),
        read_only: false,
    }];
    let sandbox: Sandbox = Sandbox::new(policy)?;
    println!("{}", hostile::audit(&sandbox, || ()));
    Ok(())
}
