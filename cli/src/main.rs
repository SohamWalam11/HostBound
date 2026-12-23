//! `hostbound`: run a WebAssembly module under a policy, or audit the
//! sandbox with the hostile-guest suite.
//!
//! ```text
//! hostbound run app.wasm --wasi --dir ./data:/data -- arg1 arg2 < input.txt
//! hostbound run app.wasm --policy policy.toml
//! hostbound policy > policy.toml
//! hostbound audit
//! hostbound infer plugin.wasm > policy.toml
//! hostbound diff plugin-1.0.wasm plugin-1.1.wasm
//! hostbound mcp --key mcp.key
//! ```
//!
//! Exit codes for `run`: the guest's own exit code when it exits; 125 when a
//! policy limit stopped it; 126 when it trapped; 2 when the module could not
//! be loaded or the options are wrong.
//!
//! `diff` exits 1 when the newer module gains a sensitive capability
//! (filesystem, network, environment, host functions).

mod mcp;
mod trace;

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use hostbound::receipt::{Receipt, ReceiptSigner};
use hostbound::{Error, Outcome, Policy, Preopen, RunReport, Sandbox, infer};

/// Exit code when a policy limit stopped the guest.
const EXIT_VIOLATION: u8 = 125;
/// Exit code when the guest trapped.
const EXIT_TRAP: u8 = 126;
/// Exit code for bad options or a module that could not be loaded.
const EXIT_USAGE: u8 = 2;

#[derive(Parser)]
#[command(
    name = "hostbound",
    version,
    about = "Run untrusted WebAssembly with bounded host cost"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a core module (WASI preview 1) or a WASI 0.2 component.
    Run(Box<RunArgs>),
    /// Run the 22 hostile guests against a policy and print the report.
    Audit {
        /// Policy file (TOML). Default: the strict default policy with WASI
        /// and one writable preopened directory.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Also run the regression guests for published Wasmtime
        /// vulnerabilities (CVE-2023-26489, CVE-2024-51745, CVE-2025-53901).
        #[arg(long)]
        cves: bool,
        /// Also run the host resource-isolation attacks of Yu et al.
        /// (USENIX Security 2025): sync and file floods, inode and disk
        /// exhaustion, thread spawning.
        #[arg(long)]
        resource: bool,
        /// Also run every `assert_exhaustion` case of the WebAssembly spec
        /// test suite (runaway recursion, stack guard pages).
        #[arg(long)]
        spec: bool,
    },
    /// Print the default policy as TOML, as a starting point for `--policy`.
    Policy,
    /// Print what a module imports and the least-privilege policy for it.
    Infer {
        /// The `.wasm` file: a core module or a component.
        module: PathBuf,
    },
    /// Compare what two versions of a module import. Exits 1 when the newer
    /// one gains a sensitive capability.
    Diff {
        /// The version you trust.
        old: PathBuf,
        /// The version to check.
        new: PathBuf,
        /// Exit 1 on any new import, not only sensitive ones.
        #[arg(long)]
        strict: bool,
    },
    /// Repeat a run recorded with `run --record` and check that it behaves
    /// the same. Exits 0 when identical, 1 when it diverged.
    Replay {
        /// The trace file.
        trace: PathBuf,
        /// The module the trace was recorded with.
        module: PathBuf,
        /// Compile in this process instead of a worker process.
        #[arg(long)]
        no_isolate: bool,
    },
    /// Create a secret key for signing receipts and print its public key.
    Keygen {
        /// Where to write the secret key. Refuses to overwrite.
        out: PathBuf,
    },
    /// Check a receipt's signature. Exits 0 when valid, 1 when not.
    Verify {
        /// The receipt file (JSON).
        receipt: PathBuf,
        /// Only accept receipts signed by this public key (hex).
        #[arg(long, value_name = "HEX")]
        public_key: Option<String>,
        /// Also check that the receipt is for this module.
        #[arg(long, value_name = "FILE")]
        module: Option<PathBuf>,
        /// Reject the receipt if its output carries this taint label
        /// (repeatable).
        #[arg(long, value_name = "LABEL")]
        deny_label: Vec<String>,
    },
    /// Serve the `run_wasm` and `inspect_wasm` tools over MCP (stdio).
    Mcp {
        /// Policy file (TOML): the ceiling for every run. Default: the strict
        /// default policy with WASI stdio and no filesystem or network.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Deadline for compiling one module, in milliseconds.
        #[arg(long, default_value_t = 30_000)]
        compile_timeout_ms: u64,
        /// Secret key file from `hostbound keygen`: every `run_wasm` result
        /// then carries a signed receipt.
        #[arg(long, value_name = "FILE")]
        key: Option<PathBuf>,
        /// Run calls that carry this taint label without writes or network
        /// (repeatable), e.g. `--confine-label web:untrusted`.
        #[arg(long, value_name = "LABEL")]
        confine_label: Vec<String>,
    },
}

#[derive(clap::Args)]
struct RunArgs {
    /// The `.wasm` file (core module or component, detected) or a `.wat` file.
    module: PathBuf,
    /// Arguments passed to the guest (after `--`). Enables WASI.
    #[arg(last = true)]
    args: Vec<String>,
    /// Policy file (TOML); the flags below override its fields.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Fuel per run (about one unit per Wasm instruction).
    #[arg(long)]
    fuel: Option<u64>,
    /// Wall-clock limit in milliseconds.
    #[arg(long)]
    timeout_ms: Option<u64>,
    /// Shared memory budget in MiB (guest memory, tables, host charges).
    #[arg(long)]
    memory_mib: Option<u64>,
    /// Enable WASI with stdio only. Implied by --dir, --env and guest args.
    #[arg(long)]
    wasi: bool,
    /// Preopen a host directory, optionally read-only. Repeatable.
    #[arg(long = "dir", value_name = "HOST[:GUEST][:ro]")]
    dirs: Vec<String>,
    /// Environment variable for the guest: KEY=VALUE. Repeatable.
    #[arg(long = "env", value_name = "KEY=VALUE")]
    envs: Vec<String>,
    /// Exported function to call in a core module.
    #[arg(long, default_value = "_start")]
    entry: String,
    /// Compile core modules in this process instead of a worker process
    /// that is killed at the compile deadline.
    #[arg(long, conflicts_with = "isolate")]
    no_isolate: bool,
    /// Compile *and run* a core module in a worker process confined by the
    /// OS (seccomp and Landlock on Linux, a Job Object on Windows), so a
    /// Wasmtime bug reaches that process, not this one.
    #[arg(long, conflicts_with_all = ["record", "receipt", "net_max_uses", "net_per_second", "net_log"])]
    isolate: bool,
    /// Deadline for compiling, in milliseconds.
    #[arg(long, default_value_t = 30_000)]
    compile_timeout_ms: u64,
    /// Let a component use this network destination: ADDR, ADDR:PORT,
    /// CIDR or [IPv6]:PORT. Repeatable. Enables WASI.
    #[arg(long = "net", value_name = "DEST")]
    nets: Vec<String>,
    /// At most N granted connects, accepts, sends and receives in total.
    #[arg(long, value_name = "N")]
    net_max_uses: Option<u64>,
    /// At most N granted connects, accepts, sends and receives per second.
    #[arg(long, value_name = "N")]
    net_per_second: Option<u32>,
    /// Print every socket use, granted or not, to stderr after the run.
    #[arg(long)]
    net_log: bool,
    /// Write a trace that `hostbound replay` can repeat exactly. Turns on
    /// deterministic clocks and randomness (with a random seed unless the
    /// policy sets one).
    #[arg(long, value_name = "FILE")]
    record: Option<PathBuf>,
    /// Write a signed receipt for this run (needs --key).
    #[arg(long, value_name = "FILE", requires = "key")]
    receipt: Option<PathBuf>,
    /// Secret key file from `hostbound keygen`, for --receipt.
    #[arg(long, value_name = "FILE")]
    key: Option<PathBuf>,
}

fn main() -> ExitCode {
    // A compile worker started by `run` (see `Sandbox::compile_isolated`).
    hostbound::compile_worker();

    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run(args) => run(*args),
        Command::Audit {
            policy,
            cves,
            resource,
            spec,
        } => audit(policy.as_deref(), cves, resource, spec),
        Command::Policy => print_policy(),
        Command::Infer { module } => infer_policy(&module),
        Command::Diff { old, new, strict } => diff(&old, &new, strict),
        Command::Replay {
            trace,
            module,
            no_isolate,
        } => replay(&trace, &module, no_isolate),
        Command::Keygen { out } => keygen(&out),
        Command::Verify {
            receipt,
            public_key,
            module,
            deny_label,
        } => verify(
            &receipt,
            public_key.as_deref(),
            module.as_deref(),
            &deny_label,
        ),
        Command::Mcp {
            policy,
            compile_timeout_ms,
            key,
            confine_label,
        } => serve_mcp(
            policy.as_deref(),
            compile_timeout_ms,
            key.as_deref(),
            confine_label,
        ),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("hostbound: {msg}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn load_policy(path: Option<&Path>) -> Result<Policy, String> {
    let Some(path) = path else {
        return Ok(Policy::default());
    };
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn print_policy() -> Result<u8, String> {
    let text = toml::to_string_pretty(&Policy::default()).map_err(|e| e.to_string())?;
    print!("{text}");
    Ok(0)
}

fn preopen(spec: &str) -> Result<Preopen, String> {
    let (spec, read_only) = match spec.strip_suffix(":ro") {
        Some(rest) => (rest, true),
        None => (spec, false),
    };
    // The text after the last ':' is the guest path only when it looks like
    // one ("/data" or "."), so a Windows host path like C:\data stays whole.
    let (host, guest) = match spec.rsplit_once(':') {
        Some((h, g)) if g.starts_with('/') || g == "." => (h, g.to_owned()),
        _ => (spec, ".".to_owned()),
    };
    if host.is_empty() {
        return Err(format!("--dir {spec}: empty host path"));
    }
    Ok(Preopen {
        host_path: PathBuf::from(host),
        guest_path: guest,
        read_only,
    })
}

fn run(a: RunArgs) -> Result<u8, String> {
    let mut policy = load_policy(a.policy.as_deref())?;
    if let Some(f) = a.fuel {
        policy.fuel = f;
    }
    if let Some(t) = a.timeout_ms {
        policy.timeout_ms = t;
    }
    if let Some(m) = a.memory_mib {
        policy.memory_budget_bytes = m.saturating_mul(1024 * 1024);
    }
    if a.wasi
        || !a.dirs.is_empty()
        || !a.envs.is_empty()
        || !a.args.is_empty()
        || !a.nets.is_empty()
    {
        let name = a
            .module
            .file_name()
            .map_or_else(|| "module".into(), |n| n.to_string_lossy().into_owned());
        let wasi = policy.enable_wasi();
        // argv[0] is the program's name, as in Wasmtime and POSIX: programs
        // that check their argument count expect it.
        if !a.args.is_empty() {
            wasi.args = std::iter::once(name)
                .chain(a.args.iter().cloned())
                .collect();
        } else if wasi.args.is_empty() {
            wasi.args = vec![name];
        }
        for e in &a.envs {
            let (k, v) = e
                .split_once('=')
                .ok_or_else(|| format!("--env {e}: expected KEY=VALUE"))?;
            wasi.env.push((k.to_owned(), v.to_owned()));
        }
        for d in &a.dirs {
            wasi.preopens.push(preopen(d)?);
        }
        wasi.network.extend(a.nets.iter().cloned());
    }
    if a.record.is_some() && policy.deterministic_seed.is_none() {
        policy.deterministic_seed = Some(trace::random_seed());
    }

    let bytes = read_module(&a.module)?;
    let stdin = if std::io::stdin().is_terminal() {
        Vec::new()
    } else {
        let mut v = Vec::new();
        std::io::stdin()
            .read_to_end(&mut v)
            .map_err(|e| format!("stdin: {e}"))?;
        v
    };

    if a.isolate {
        if is_component(&bytes) {
            return Err("--isolate runs core modules only".into());
        }
        let sandbox: Sandbox = Sandbox::new(policy).map_err(|e| e.to_string())?;
        let exe = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
        let r = sandbox
            .run_isolated(
                &bytes,
                &a.entry,
                &stdin,
                &exe,
                Duration::from_millis(a.compile_timeout_ms),
            )
            .map_err(|e| e.to_string())?;
        return Ok(finish_isolated(&r));
    }
    let guard = (a.net_log || a.net_max_uses.is_some() || a.net_per_second.is_some()).then(|| {
        let mut g = hostbound::NetworkGuard::new();
        if let Some(n) = a.net_max_uses {
            g = g.max_uses(n);
        }
        if let Some(n) = a.net_per_second {
            g = g.per_second(n);
        }
        Arc::new(g)
    });
    // Read the key before running, so a bad key fails fast.
    let signer = match &a.key {
        Some(path) => Some(read_signer(path)?),
        None => None,
    };

    let isolate = (!a.no_isolate).then_some(Duration::from_millis(a.compile_timeout_ms));
    let report = execute(&policy, &bytes, &a.entry, &stdin, isolate, guard.clone())?;
    let code = finish(&report);

    if let Some(g) = guard.filter(|_| a.net_log) {
        for e in g.events() {
            let verdict = if e.granted { "granted" } else { "denied" };
            eprintln!("hostbound: net {} {} {verdict}", e.kind.as_str(), e.addr);
        }
        if g.dropped_events() > 0 {
            eprintln!(
                "hostbound: net log full, {} more events",
                g.dropped_events()
            );
        }
    }
    if let Some(path) = &a.record {
        trace::record(path, &bytes, &policy, &a.entry, &stdin, &report)?;
        eprintln!("hostbound: trace written to {}", path.display());
    }
    if let (Some(path), Some(signer)) = (&a.receipt, &signer) {
        let receipt = signer
            .sign(&bytes, &policy, &stdin, &report)
            .map_err(|e| e.to_string())?;
        let json = receipt.to_json().map_err(|e| e.to_string())?;
        std::fs::write(path, json).map_err(|e| format!("{}: {e}", path.display()))?;
        eprintln!("hostbound: receipt written to {}", path.display());
    }
    Ok(code)
}

/// Compiles and runs one module or component. `isolate` is the compile
/// deadline for a worker process, or `None` to compile in this process.
fn execute(
    policy: &Policy,
    bytes: &[u8],
    entry: &str,
    stdin: &[u8],
    isolate: Option<Duration>,
    guard: Option<Arc<hostbound::NetworkGuard>>,
) -> Result<RunReport<()>, String> {
    let mut sandbox: Sandbox = Sandbox::new(policy.clone()).map_err(|e| e.to_string())?;
    if let Some(g) = guard {
        sandbox.on_network(move |e| g.check(e));
    }
    if is_component(bytes) {
        let c = sandbox.compile_component(bytes).map_err(load_error)?;
        sandbox.run_component(&c, stdin, ())
    } else {
        let m = match isolate {
            None => sandbox.compile(bytes),
            Some(deadline) => {
                let exe = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
                sandbox.compile_isolated(bytes, &exe, deadline)
            }
        }
        .map_err(load_error)?;
        sandbox.run(&m, entry, stdin, ())
    }
    .map_err(|e| e.to_string())
}

fn replay(trace_path: &Path, module: &Path, no_isolate: bool) -> Result<u8, String> {
    let (trace, stdin) = trace::load(trace_path)?;
    let bytes = read_module(module)?;
    if hostbound::receipt::sha256(&bytes) != trace.module_sha256 {
        return Err(format!(
            "{} is not the module this trace was recorded with",
            module.display()
        ));
    }
    if trace.hostbound != env!("CARGO_PKG_VERSION") {
        eprintln!(
            "hostbound: note: recorded with hostbound {}, replaying with {}",
            trace.hostbound,
            env!("CARGO_PKG_VERSION")
        );
    }
    let engine = hostbound::engine_fingerprint(&trace.policy).map_err(|e| e.to_string())?;
    let engine_changed = !trace.engine.is_empty() && trace.engine != engine;
    if engine_changed {
        eprintln!(
            "hostbound: note: recorded on engine {}, replaying on {engine} (another Wasmtime version, compiler setting or target)",
            trace.engine
        );
    }
    for (then, now) in trace
        .preopens
        .iter()
        .zip(trace::preopen_digests(&trace.policy))
    {
        if then.sha256.is_none() || now.sha256.is_none() {
            eprintln!(
                "hostbound: note: {} is too large to compare",
                then.guest_path
            );
        } else if *then != now {
            eprintln!(
                "hostbound: warning: the files in {} differ from the recording",
                then.guest_path
            );
        }
    }
    let isolate = (!no_isolate).then_some(Duration::from_secs(30));
    let report = execute(&trace.policy, &bytes, &trace.entry, &stdin, isolate, None)?;
    finish(&report);
    let diffs = trace.result.differences(&trace::TraceResult::of(&report));
    if diffs.is_empty() {
        eprintln!("hostbound: replay identical to the recording");
        Ok(0)
    } else {
        for d in &diffs {
            eprintln!("hostbound: replay differs: {d}");
        }
        if engine_changed {
            eprintln!(
                "hostbound: the engine changed since the recording, which can change fuel and floating-point results"
            );
        }
        Ok(1)
    }
}

fn read_signer(path: &Path) -> Result<ReceiptSigner, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    ReceiptSigner::from_secret_hex(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn keygen(out: &Path) -> Result<u8, String> {
    let signer = ReceiptSigner::generate().map_err(|e| e.to_string())?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(out)
        .map_err(|e| format!("{}: {e}", out.display()))?;
    writeln!(file, "{}", signer.secret_hex()).map_err(|e| format!("{}: {e}", out.display()))?;
    println!("{}", signer.public_key_hex());
    eprintln!(
        "hostbound: secret key written to {}; the public key is above",
        out.display()
    );
    Ok(0)
}

fn verify(
    path: &Path,
    public_key: Option<&str>,
    module: Option<&Path>,
    deny: &[String],
) -> Result<u8, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let receipt = Receipt::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let checked = match public_key {
        Some(k) => receipt.verify_with(k),
        None => receipt.verify(),
    };
    if let Err(e) = checked {
        println!("invalid: {e}");
        return Ok(1);
    }
    if let Some(m) = module
        && !receipt.is_for_module(&read_module(m)?)
    {
        println!("invalid: the receipt is for another module");
        return Ok(1);
    }
    let p = &receipt.payload;
    if let Some(l) = p.labels.iter().find(|l| deny.contains(l)) {
        println!("invalid: the output carries the denied label {l}");
        return Ok(1);
    }
    let ended = match p.exit_code {
        Some(c) => format!("exited {c}"),
        None => format!("{}: {}", p.outcome, p.detail),
    };
    println!(
        "valid: {ended} · fuel {} · peak memory {} KiB · module {}",
        p.fuel_consumed,
        p.peak_memory_bytes.div_ceil(1024),
        p.module_sha256
    );
    if !p.labels.is_empty() {
        println!("labels: {}", p.labels.join(", "));
    }
    if public_key.is_none() {
        println!(
            "signed by {} (pass --public-key to require a trusted key)",
            receipt.public_key
        );
    }
    Ok(0)
}

/// A component's header has layer 1 where a core module has version 1
/// (bytes 4..8 are `0d 00 01 00` instead of `01 00 00 00`).
fn is_component(bytes: &[u8]) -> bool {
    bytes.get(6..8) == Some(&[1, 0])
}

fn load_error(e: Error) -> String {
    format!("module rejected: {e}")
}

fn finish(r: &RunReport<()>) -> u8 {
    let _ = std::io::stdout().write_all(&r.stdout);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&r.stderr);
    let (what, code) = match &r.outcome {
        Outcome::Exited(c) => (format!("exited {c}"), u8::try_from(*c).unwrap_or(1)),
        Outcome::Violation(v) => (format!("stopped: {v}"), EXIT_VIOLATION),
        Outcome::Trap(t) => (format!("trapped: {t}"), EXIT_TRAP),
    };
    let mut notes = String::new();
    if r.stdout_truncated {
        notes.push_str(" · stdout truncated");
    }
    if r.stderr_truncated {
        notes.push_str(" · stderr truncated");
    }
    eprintln!(
        "hostbound: {what} · fuel {} · peak memory {} KiB · {:.1} ms{notes}",
        r.fuel_consumed,
        r.peak_budget_bytes.div_ceil(1024),
        r.elapsed.as_secs_f64() * 1000.0,
    );
    code
}

fn finish_isolated(r: &hostbound::IsolatedReport) -> u8 {
    use hostbound::IsolatedOutcome as O;
    let _ = std::io::stdout().write_all(&r.stdout);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&r.stderr);
    let (what, code) = match &r.outcome {
        O::Exited(c) => (format!("exited {c}"), u8::try_from(*c).unwrap_or(1)),
        O::Violation { message, .. } => (format!("stopped: {message}"), EXIT_VIOLATION),
        O::Trap(t) => (format!("trapped: {t}"), EXIT_TRAP),
        O::Rejected(m) => (format!("module rejected: {m}"), EXIT_USAGE),
        O::WorkerDied(m) => (format!("worker died: {m}"), EXIT_TRAP),
        _ => ("unknown outcome".to_owned(), EXIT_TRAP),
    };
    let confined = if r.confinement.is_empty() {
        "process only".to_owned()
    } else {
        r.confinement.join(", ")
    };
    eprintln!(
        "hostbound: {what} · fuel {} · peak memory {} KiB · {:.1} ms · isolated ({confined})",
        r.fuel_consumed,
        r.peak_budget_bytes.div_ceil(1024),
        r.elapsed.as_secs_f64() * 1000.0,
    );
    code
}

fn audit(policy: Option<&Path>, cves: bool, resource: bool, spec: bool) -> Result<u8, String> {
    let dir = std::env::temp_dir().join(format!("hostbound-audit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let policy = match policy {
        Some(p) => load_policy(Some(p))?,
        None => {
            let mut p = Policy::default();
            p.enable_wasi().preopens = vec![Preopen {
                host_path: dir.clone(),
                guest_path: "/sandbox".into(),
                read_only: false,
            }];
            p
        }
    };
    let sandbox: Sandbox = Sandbox::new(policy).map_err(|e| e.to_string())?;
    let report = hostbound::hostile::audit(&sandbox, || ());
    println!("{report}");
    let mut passed = report.passed();
    use hostbound::hostile::{audit_guests, cve_guests, resource_guests, spec_guests};
    for (wanted, suite) in [
        (cves, cve_guests()),
        (resource, resource_guests()),
        (spec, spec_guests()),
    ] {
        if wanted {
            let extra = audit_guests(&sandbox, suite, || ());
            println!("{extra}");
            passed &= extra.passed();
        }
    }
    match hostbound::hostile::timer_resolution(&sandbox, ()) {
        Ok(Some(d)) => {
            println!("finest timer a guest can build: {d:?} (timing attacks need ~100 ns)")
        }
        Ok(None) => println!("finest timer a guest can build: none"),
        Err(e) => println!("timer probe failed: {e}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(if passed { 0 } else { 1 })
}

/// Reads a `.wasm` file, or a `.wat` text file and assembles it.
fn read_module(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    wat::parse_bytes(&bytes)
        .map(std::borrow::Cow::into_owned)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn read_capabilities(path: &Path) -> Result<infer::Capabilities, String> {
    let bytes = read_module(path)?;
    infer::capabilities(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn infer_policy(module: &Path) -> Result<u8, String> {
    let caps = read_capabilities(module)?;
    let kind = if caps.component {
        "component"
    } else {
        "core module"
    };
    println!(
        "# Least-privilege policy for {} ({kind}).",
        module.display()
    );
    if caps.requirements.is_empty() {
        println!("# Imports: none.");
    } else {
        println!("# Imports:");
        for r in &caps.requirements {
            println!("#   {:<14} {}", r.capability.as_str(), r.import);
        }
    }
    for note in caps.notes() {
        println!("# NOTE: {note}");
    }
    println!();
    let text = toml::to_string_pretty(&caps.policy()).map_err(|e| e.to_string())?;
    print!("{text}");
    Ok(0)
}

fn diff(old: &Path, new: &Path, strict: bool) -> Result<u8, String> {
    let d = infer::diff(&read_capabilities(old)?, &read_capabilities(new)?);
    for r in &d.added {
        println!("+ {:<14} {}", r.capability.as_str(), r.import);
    }
    for r in &d.removed {
        println!("- {:<14} {}", r.capability.as_str(), r.import);
    }
    if d.added.is_empty() && d.removed.is_empty() {
        println!("no change in imports");
    }
    for c in &d.new_classes {
        let tag = if c.is_sensitive() { " (sensitive)" } else { "" };
        println!("new capability: {c}{tag}");
    }
    Ok(if d.escalates() || (strict && !d.added.is_empty()) {
        1
    } else {
        0
    })
}

fn serve_mcp(
    policy: Option<&Path>,
    compile_timeout_ms: u64,
    key: Option<&Path>,
    confine: Vec<String>,
) -> Result<u8, String> {
    let ceiling = match policy {
        Some(p) => load_policy(Some(p))?,
        None => {
            let mut p = Policy::default();
            p.enable_wasi();
            p
        }
    };
    // Fail at startup, not on the first call, if the policy is invalid.
    ceiling.validate().map_err(|e| e.to_string())?;
    let exe = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
    let signer = key.map(read_signer).transpose()?;
    if let Some(s) = &signer {
        eprintln!(
            "hostbound mcp: signing receipts with {}",
            s.public_key_hex()
        );
    }
    let server = mcp::Server::new(
        ceiling,
        exe,
        Duration::from_millis(compile_timeout_ms),
        signer,
        confine,
    );
    server.serve().map_err(|e| format!("mcp: {e}"))?;
    Ok(0)
}
