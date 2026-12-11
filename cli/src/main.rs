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
//! hostbound mcp
//! ```
//!
//! Exit codes for `run`: the guest's own exit code when it exits; 125 when a
//! policy limit stopped it; 126 when it trapped; 2 when the module could not
//! be loaded or the options are wrong.
//!
//! `diff` exits 1 when the newer module gains a sensitive capability
//! (filesystem, network, environment, host functions).

mod mcp;

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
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
    Run(RunArgs),
    /// Run the 22 hostile guests against a policy and print the report.
    Audit {
        /// Policy file (TOML). Default: the strict default policy with WASI
        /// and one writable preopened directory.
        #[arg(long)]
        policy: Option<PathBuf>,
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
    /// Serve the `run_wasm` and `inspect_wasm` tools over MCP (stdio).
    Mcp {
        /// Policy file (TOML): the ceiling for every run. Default: the strict
        /// default policy with WASI stdio and no filesystem or network.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Deadline for compiling one module, in milliseconds.
        #[arg(long, default_value_t = 30_000)]
        compile_timeout_ms: u64,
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
    #[arg(long)]
    no_isolate: bool,
    /// Deadline for compiling, in milliseconds.
    #[arg(long, default_value_t = 30_000)]
    compile_timeout_ms: u64,
}

fn main() -> ExitCode {
    // A compile worker started by `run` (see `Sandbox::compile_isolated`).
    hostbound::compile_worker();

    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run(args) => run(args),
        Command::Audit { policy } => audit(policy.as_deref()),
        Command::Policy => print_policy(),
        Command::Infer { module } => infer_policy(&module),
        Command::Diff { old, new, strict } => diff(&old, &new, strict),
        Command::Mcp {
            policy,
            compile_timeout_ms,
        } => serve_mcp(policy.as_deref(), compile_timeout_ms),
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
    if a.wasi || !a.dirs.is_empty() || !a.envs.is_empty() || !a.args.is_empty() {
        let name = a
            .module
            .file_name()
            .map_or_else(|| "module".into(), |n| n.to_string_lossy().into_owned());
        let wasi = policy.enable_wasi();
        if !a.args.is_empty() {
            wasi.args = std::iter::once(name)
                .chain(a.args.iter().cloned())
                .collect();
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

    let sandbox: Sandbox = Sandbox::new(policy).map_err(|e| e.to_string())?;
    let compile_timeout = Duration::from_millis(a.compile_timeout_ms);
    let report = if is_component(&bytes) {
        let c = sandbox.compile_component(&bytes).map_err(load_error)?;
        sandbox.run_component(&c, &stdin, ())
    } else {
        let m = if a.no_isolate {
            sandbox.compile(&bytes)
        } else {
            let exe = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
            sandbox.compile_isolated(&bytes, &exe, compile_timeout)
        }
        .map_err(load_error)?;
        sandbox.run(&m, &a.entry, &stdin, ())
    }
    .map_err(|e| e.to_string())?;
    Ok(finish(&report))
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

fn audit(policy: Option<&Path>) -> Result<u8, String> {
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
    let _ = std::fs::remove_dir_all(&dir);
    println!("{report}");
    Ok(if report.passed() { 0 } else { 1 })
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

fn serve_mcp(policy: Option<&Path>, compile_timeout_ms: u64) -> Result<u8, String> {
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
    let server = mcp::Server::new(ceiling, exe, Duration::from_millis(compile_timeout_ms));
    server.serve().map_err(|e| format!("mcp: {e}"))?;
    Ok(0)
}
