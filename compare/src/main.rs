//! Runs hostbound's hostile suite through Extism and boxwren, with settings
//! as close as each allows to hostbound's WASI profile, and prints all
//! three reports.
//!
//! Neither competitor exposes structured stop reasons for every case, so
//! their errors are mapped by message text; anything unrecognised is
//! printed verbatim as `Other` and counts as not contained.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use hostbound::hostile::Stop as K;
use hostbound::hostile::{self, HostileGuest, Observed};
use hostbound::{Policy, Preopen, Sandbox};

const STUCK_AFTER: Duration = Duration::from_secs(3);
const FUEL: u64 = 500_000_000;

fn with_watchdog(bytes: Vec<u8>, dir: PathBuf, f: fn(&[u8], &Path) -> Observed) -> Observed {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f(&bytes, &dir));
    });
    rx.recv_timeout(STUCK_AFTER)
        .unwrap_or_else(|_| Observed::Other(format!("still running after {STUCK_AFTER:?}")))
}

fn by_message(msg: &str) -> Observed {
    let m = msg.to_lowercase();
    if m.contains("unknown import") || m.contains("incompatible import") {
        Observed::Violation(K::ImportDenied)
    } else if m.contains("fuel") {
        Observed::Violation(K::FuelExhausted)
    } else if m.contains("timeout") || m.contains("timed out") || m.contains("interrupt") {
        Observed::Violation(K::Timeout)
    } else if m.contains("stack") {
        Observed::Violation(K::StackOverflow)
    } else if m == "oom" || (m.contains("memory") && (m.contains("limit") || m.contains("exceed")))
    {
        Observed::Violation(K::MemoryLimit)
    } else if m.contains("table") && (m.contains("limit") || m.contains("exceed")) {
        Observed::Violation(K::TableLimit)
    } else if m.contains("too large") || m.contains("module size") {
        Observed::Violation(K::ModuleTooLarge)
    } else if m.contains("resource table") {
        Observed::Violation(K::ResourceLimit)
    } else if m.contains("failed to parse") || m.contains("invalid") || m.contains("magic") {
        Observed::Invalid
    } else if m.contains("wasm trap") || m.contains("unreachable") || m.contains("out of bounds") {
        Observed::Trap
    } else {
        Observed::Other(msg.chars().take(160).collect())
    }
}

// ---------------------------------------------------------------- Extism

fn extism_run(bytes: &[u8], dir: &Path) -> Observed {
    use extism::{Manifest, PluginBuilder, Wasm};
    let manifest = Manifest::new([Wasm::data(bytes.to_vec())])
        .with_memory_max(1024) // 64 MiB, like hostbound's budget
        .with_timeout(Duration::from_secs(1))
        .with_allowed_path(dir.display().to_string(), "/sandbox");
    let plugin = PluginBuilder::new(manifest)
        .with_wasi(true)
        .with_fuel_limit(FUEL)
        .build();
    let mut plugin = match plugin {
        Ok(p) => p,
        Err(e) => return by_message(&format!("{e:#}")),
    };
    match plugin.call::<&[u8], &[u8]>("_start", b"") {
        Ok(_) => Observed::Exit(0),
        Err(e) => {
            // Extism reports WASI exit codes through the error.
            let msg = format!("{e:#}");
            if let Some(code) = exit_code(&msg) {
                Observed::Exit(code)
            } else {
                by_message(&msg)
            }
        }
    }
}

fn exit_code(msg: &str) -> Option<i32> {
    let i = msg
        .find("exit status ")
        .or_else(|| msg.find("exit code "))?;
    let rest = &msg[i..];
    let digits: String = rest
        .split_whitespace()
        .nth(2)?
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse().ok()
}

// --------------------------------------------------------------- boxwren

fn boxwren_run(bytes: &[u8], dir: &Path) -> Observed {
    use boxwren::{DirGrant, Engine, Entry, Grants, Limits, RunRequest, Status};
    // boxwren's README: reuse one engine across runs.
    static ENGINE: std::sync::OnceLock<Option<Engine>> = std::sync::OnceLock::new();
    let Some(engine) = ENGINE.get_or_init(|| Engine::new().ok()) else {
        return Observed::Other("boxwren engine failed to start".into());
    };
    let limits = Limits {
        fuel: FUEL,
        memory_bytes: 64 << 20,
        wall_time: Duration::from_secs(1),
        ..Limits::default()
    };
    let grants = Grants {
        dirs: vec![DirGrant {
            host: dir.to_path_buf(),
            guest: "/sandbox".into(),
            writable: true,
        }],
        ..Grants::default()
    };
    let report = engine.execute(RunRequest {
        wasm: bytes.to_vec(),
        entry: Entry::Command {
            args: vec!["guest".into()],
        },
        limits,
        grants,
        args: Vec::new(),
    });
    let report = match report {
        Ok(r) => r,
        Err(e) => return by_message(&e.to_string()),
    };
    match report.status {
        Status::Success => Observed::Exit(report.exit_code.unwrap_or(0)),
        Status::FuelExhausted => Observed::Violation(K::FuelExhausted),
        Status::MemoryLimited => Observed::Violation(K::MemoryLimit),
        Status::TimedOut | Status::Killed => Observed::Violation(K::Timeout),
        Status::Trapped { message } => match report.exit_code {
            Some(code) => Observed::Exit(code),
            None => match by_message(&message) {
                Observed::Other(_) => Observed::Trap,
                o => o,
            },
        },
        Status::Rejected { message } => by_message(&message),
    }
}

// ------------------------------------------------------------------ main

/// Wall time per call over `n` calls, after 20 warm-up calls.
struct Timing {
    mean: Duration,
    p50: Duration,
    p95: Duration,
    p99: Duration,
}

impl std::fmt::Display for Timing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let us = |d: Duration| d.as_secs_f64() * 1e6;
        write!(
            f,
            "{:>9.1} {:>9.1} {:>9.1} {:>9.1}",
            us(self.mean),
            us(self.p50),
            us(self.p95),
            us(self.p99)
        )
    }
}

fn measure(n: u32, mut f: impl FnMut()) -> Timing {
    for _ in 0..20 {
        f();
    }
    let mut samples: Vec<Duration> = (0..n)
        .map(|_| {
            let start = std::time::Instant::now();
            f();
            start.elapsed()
        })
        .collect();
    samples.sort();
    // Nearest-rank percentile.
    let pct = |p: f64| samples[((p * f64::from(n)).ceil() as usize).clamp(1, samples.len()) - 1];
    Timing {
        mean: samples.iter().sum::<Duration>() / n,
        p50: pct(0.50),
        p95: pct(0.95),
        p99: pct(0.99),
    }
}

/// Per-call cost of compile + run of a trivial WASI command, through each
/// tool's normal API. Extism and boxwren compile on every call through these
/// entry points, so hostbound is measured the same way, and also with the
/// module compiled once.
fn timing(dir: &Path) -> anyhow::Result<()> {
    const N: u32 = 300;
    // Binary for `(module (func (export "_start")))`.
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.extend_from_slice(&[1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 7, 10, 1, 6]);
    wasm.extend_from_slice(b"_start");
    wasm.extend_from_slice(&[0, 0, 10, 4, 1, 2, 0, 0x0b]);

    let ex = measure(N, || {
        assert_eq!(extism_run(&wasm, dir), Observed::Exit(0));
    });
    let bx = measure(N, || {
        assert_eq!(boxwren_run(&wasm, dir), Observed::Exit(0));
    });
    let mut policy = Policy {
        timeout_ms: 1_000,
        ..Policy::default()
    };
    policy.enable_wasi().preopens = vec![Preopen {
        host_path: dir.to_path_buf(),
        guest_path: "/sandbox".into(),
        read_only: false,
    }];
    let sandbox: Sandbox = Sandbox::new(policy)?;
    let hb = measure(N, || {
        let m = sandbox.compile(&wasm).unwrap();
        assert!(matches!(
            sandbox.run(&m, "_start", b"", ()).unwrap().outcome,
            hostbound::Outcome::Exited(0)
        ));
    });
    let m = sandbox.compile(&wasm)?;
    let hb_run = measure(N, || {
        sandbox.run(&m, "_start", b"", ()).unwrap();
    });
    // Extism's compile-once path: CompiledPlugin, then a Plugin per run.
    let manifest = extism::Manifest::new([extism::Wasm::data(wasm.clone())])
        .with_memory_max(1024)
        .with_timeout(Duration::from_secs(1))
        .with_allowed_path(dir.display().to_string(), "/sandbox");
    let compiled = extism::CompiledPlugin::new(
        extism::PluginBuilder::new(manifest)
            .with_wasi(true)
            .with_fuel_limit(FUEL),
    )?;
    let ex_run = measure(N, || {
        let mut p = extism::Plugin::new_from_compiled(&compiled).unwrap();
        p.call::<&[u8], &[u8]>("_start", b"").unwrap();
    });
    let head = format!("{:>9} {:>9} {:>9} {:>9}", "mean", "p50", "p95", "p99");
    println!("== per call, compile + run, empty WASI command, {N} calls (us)");
    println!("                   {head}");
    println!("Extism 1.41.0      {ex}");
    println!("boxwren 0.2.5      {bx}");
    println!("hostbound 0.1.3    {hb}");
    println!("== per call, module compiled once (us)");
    println!("                   {head}");
    println!("Extism 1.41.0      {ex_run}");
    println!("boxwren 0.2.5      (no compile-once API: execute takes bytes)");
    println!("hostbound 0.1.3    {hb_run}");
    Ok(())
}

// ------------------------------------------------------- runtime CLIs

/// A runtime command line: program, arguments before the module, and whether its
/// stderr wording is known well enough to classify.
struct Cli {
    label: &'static str,
    program: &'static str,
    args: &'static [&'static str],
}

/// Each CLI with its documented limit flags, set as close to hostbound's WASI
/// profile as the CLI allows. The guest's working directory is preopened as
/// `/sandbox`.
const CLIS: &[Cli] = &[
    Cli {
        label: "Wasmtime 51 CLI (fuel, timeout, memory cap)",
        program: "wasmtime",
        args: &[
            "run",
            "--dir",
            ".::/sandbox",
            "-W",
            "fuel=500000000",
            "-W",
            "timeout=1s",
            "-W",
            "max-memory-size=67108864",
            "-W",
            "trap-on-grow-failure=y",
        ],
    },
    Cli {
        label: "Wasmtime 51 CLI (+ every host-side -S/-W limit)",
        program: "wasmtime",
        args: &[
            "run",
            "--dir",
            ".::/sandbox",
            "-W",
            "fuel=500000000",
            "-W",
            "timeout=1s",
            "-W",
            "max-memory-size=67108864",
            "-W",
            "trap-on-grow-failure=y",
            "-W",
            "max-table-elements=10000",
            "-S",
            "max-resources=256",
            "-S",
            "hostcall-fuel=1048576",
            "-S",
            "max-random-size=65536",
            "-S",
            "max-io-size=65536",
        ],
    },
    Cli {
        label: "WasmEdge 0.18.1 CLI (time, gas, page limits)",
        program: "wasmedge",
        args: &[
            "--dir",
            "/sandbox:.",
            "--time-limit",
            "1000",
            "--enable-gas-measuring",
            "--gas-limit",
            "500000000",
            "--memory-page-limit",
            "1024",
        ],
    },
    Cli {
        label: "Wasmer 7.5.0 CLI (no fuel/time/memory flags exist)",
        program: "wasmer",
        args: &["run", "--volume", ".:/sandbox"],
    },
];

const CLI_WATCHDOG: Duration = Duration::from_secs(5);

fn run_cli(cli: &Cli, wasm: &Path, dir: &Path) -> Observed {
    use std::process::{Command, Stdio};
    let mut child = match Command::new(cli.program)
        .args(cli.args)
        .arg(wasm)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return Observed::Other(format!("cannot start {}: {e}", cli.program)),
    };
    // Runtimes differ in where they report errors (WasmEdge logs to stdout), so
    // both streams are read. Each is drained fully so a flooding guest cannot
    // block on a full pipe; only the last 64 KiB is kept, because a runtime's
    // error line comes after whatever the guest printed.
    fn drain(
        mut r: Option<impl std::io::Read + Send + 'static>,
    ) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut buf = [0u8; 8192];
            if let Some(r) = r.as_mut() {
                while let Ok(n) = r.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    kept.extend_from_slice(&buf[..n]);
                    if kept.len() > 128 * 1024 {
                        kept.drain(..kept.len() - 64 * 1024);
                    }
                }
            }
            String::from_utf8_lossy(&kept).into_owned()
        })
    }
    let out_reader = drain(child.stdout.take());
    let reader = drain(child.stderr.take());
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() >= CLI_WATCHDOG => {
                let _ = child.kill();
                let _ = child.wait();
                return Observed::Other(format!("still running after {CLI_WATCHDOG:?}"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => return Observed::Other(e.to_string()),
        }
    };
    let err = reader.join().unwrap_or_default();
    let out = out_reader.join().unwrap_or_default();
    // Runtime log lines only: guest output (e.g. stdout-flood's bytes) is not text.
    let logs: String = out
        .lines()
        .filter(|l| l.contains("[error]") || l.contains("[warning]"))
        .collect::<Vec<_>>()
        .join("\n");
    let err = format!("{err}\n{logs}");
    let code = status.code().unwrap_or(-1);
    if err.trim().is_empty() {
        return Observed::Exit(code);
    }
    match by_cli_message(&err) {
        Some(o) => o,
        // Text we cannot classify: treat a guest-style exit code as an exit.
        None if code == 0 || code == 1 => Observed::Exit(code),
        None => Observed::Other(err.lines().last().unwrap_or("").chars().take(160).collect()),
    }
}

/// Maps the error text of the runtime CLIs to an outcome.
fn by_cli_message(err: &str) -> Option<Observed> {
    let m = err.to_lowercase();
    let has = |s: &str| m.contains(s);
    Some(if has("fuel") || has("cost limit exceeded") || has("gas") {
        Observed::Violation(K::FuelExhausted)
    } else if has("interrupt") || has("timeout") || has("timed out") || has("time limit") {
        Observed::Violation(K::Timeout)
    } else if has("stack") && (has("overflow") || has("exhausted") || has("exceeded")) {
        Observed::Violation(K::StackOverflow)
    } else if has("unknown import")
        || has("incompatible import")
        || has("import") && has("not found")
        || has("unknown module")
    {
        Observed::Violation(K::ImportDenied)
    } else if has("resource table") || has("no free keys") {
        Observed::Violation(K::ResourceLimit)
    } else if has("hostcall") {
        Observed::Violation(K::HostcallTooLarge)
    } else if has("table") && (has("limit") || has("exceed") || has("grow")) {
        Observed::Violation(K::TableLimit)
    } else if has("memory") && (has("limit") || has("exceed") || has("grow") || has("allocat")) {
        Observed::Violation(K::MemoryLimit)
    } else if has("magic")
        || has("malformed")
        || has("failed to parse")
        || has("invalid")
        || has("validat")
    {
        Observed::Invalid
    } else if has("trap")
        || has("unreachable")
        || has("out of bounds")
        // A runtime-side failure with a wasm backtrace (for example Wasmtime's
        // "requested len … exceeds limit" from `get-random-bytes`): the
        // runtime stopped the guest; it did not exit on its own.
        || has("wasm backtrace")
        || has("failed to run main module")
    {
        Observed::Trap
    } else {
        return None;
    })
}

fn cli_audit(dir: &Path) -> anyhow::Result<()> {
    let wasm_dir = tempfile::tempdir()?;
    for cli in CLIS {
        println!("== {}", cli.label);
        println!("   {} {} <module>", cli.program, cli.args.join(" "));
        let report =
            hostile::audit_with(CLI_WATCHDOG + Duration::from_secs(1), |g: &HostileGuest| {
                let file = wasm_dir.path().join(format!("{}.wasm", g.id));
                if std::fs::write(&file, g.bytes()).is_err() {
                    return Observed::Other("cannot write module".into());
                }
                run_cli(cli, &file, dir)
            });
        println!("{report}\n");
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().to_path_buf();
    if std::env::args().any(|a| a == "--timing") {
        return timing(&p);
    }
    if std::env::args().any(|a| a == "--cli") {
        return cli_audit(&p);
    }
    let wall = STUCK_AFTER + Duration::from_secs(1);

    println!("== Extism {}", "1.41.0");
    let ex = hostile::audit_with(wall, |g: &HostileGuest| {
        with_watchdog(g.bytes(), p.clone(), extism_run)
    });
    println!("{ex}\n");

    println!("== boxwren {}", "0.2.5");
    let bx = hostile::audit_with(wall, |g: &HostileGuest| {
        with_watchdog(g.bytes(), p.clone(), boxwren_run)
    });
    println!("{bx}\n");

    println!("== hostbound 0.1.3");
    let mut policy = Policy {
        timeout_ms: 1_000,
        ..Policy::default()
    };
    policy.enable_wasi().preopens = vec![Preopen {
        host_path: p.clone(),
        guest_path: "/sandbox".into(),
        read_only: false,
    }];
    let sandbox: Sandbox = Sandbox::new(policy)?;
    println!("{}", hostile::audit(&sandbox, || ()));
    Ok(())
}
