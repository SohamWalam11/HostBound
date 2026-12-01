//! Out-of-process compilation ([`Sandbox::compile_isolated`]).
//!
//! Cranelift compilation runs on the calling thread and cannot be cancelled
//! (wasmtime#15466), so a hostile module can hold the host for as long as
//! compiling it takes. Here a worker process compiles instead. The parent kills
//! it at the deadline and loads the precompiled artifact from the worker's
//! stdout pipe.
//!
//! [`Sandbox::compile_isolated`]: crate::Sandbox::compile_isolated

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use wasmtime::{Engine, Module};

use crate::error::{Error, Violation};

/// Set in the worker's environment to the guest's stack limit in bytes.
const WORKER_ENV: &str = "HOSTBOUND_COMPILE_WORKER";
/// First bytes of every artifact the worker writes, so a program that is not
/// a worker cannot be mistaken for one.
const MAGIC: &[u8] = b"hostbound-artifact-v1\n";

/// Turns this process into a compile worker when the parent asked for one.
///
/// Call this first in `main` of any program passed to
/// [`Sandbox::compile_isolated`](crate::Sandbox::compile_isolated). In a
/// normal run it returns immediately. In a worker run it reads a module from
/// stdin, writes the artifact to stdout and exits without returning.
pub fn compile_worker() {
    let Some(stack) = std::env::var(WORKER_ENV)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    else {
        return;
    };
    let code = match worker(stack) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("hostbound compile worker: {e}");
            1
        }
    };
    std::process::exit(code);
}

fn worker(stack: usize) -> Result<(), String> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let engine = crate::sandbox::engine_for(stack, false).map_err(|e| e.to_string())?;
    let artifact = engine
        .precompile_module(&bytes)
        .map_err(|e| format!("{e:#}"))?;
    let mut out = std::io::stdout().lock();
    out.write_all(MAGIC)
        .and_then(|()| out.write_all(&artifact))
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

/// Runs `worker` on `bytes` and returns the artifact.
pub(crate) fn compile(
    worker: &Path,
    bytes: &[u8],
    stack: usize,
    timeout: Duration,
) -> Result<Vec<u8>, Error> {
    let setup = |what: &str, e: std::io::Error| Error::Setup(format!("compile worker {what}: {e}"));
    let mut child = Command::new(worker)
        .env(WORKER_ENV, stack.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| setup("start", e))?;

    // Feed stdin and drain stdout/stderr on threads so no pipe can fill up and
    // block the worker while the parent watches the clock.
    let mut stdin = child.stdin.take();
    let input = bytes.to_vec();
    let feeder = std::thread::spawn(move || {
        if let Some(s) = stdin.as_mut() {
            let _ = s.write_all(&input);
        }
    });
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(s) = stdout.as_mut() {
            let _ = s.read_to_end(&mut v);
        }
        v
    });
    let mut stderr = child.stderr.take();
    let err_reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.take(64 * 1024).read_to_end(&mut v);
        }
        v
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().map_err(|e| setup("wait", e))? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Violation::CompileTimeout {
                    limit_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                }
                .into());
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    let _ = feeder.join();
    let out = reader.join().unwrap_or_default();
    let err = err_reader.join().unwrap_or_default();
    if !status.success() {
        let msg = String::from_utf8_lossy(&err).trim().to_owned();
        return Err(Error::InvalidModule(if msg.is_empty() {
            format!("compile worker exited with {status}")
        } else {
            msg
        }));
    }
    out.strip_prefix(MAGIC).map(<[u8]>::to_vec).ok_or_else(|| {
        Error::Setup("compile worker output is not an artifact: does the worker program call `hostbound::compile_worker()` first in main?".into())
    })
}

/// Loads an artifact produced by [`compile`].
pub(crate) fn load(engine: &Engine, artifact: &[u8]) -> Result<Module, Error> {
    // SAFETY: `Module::deserialize` requires that the bytes are an artifact
    // produced by Wasmtime, because it maps them as executable code. These
    // bytes come from Wasmtime's `precompile_module`, run by a worker process
    // this crate started, read from that process's stdout pipe (never from
    // disk), and prefixed with MAGIC. Wasmtime also checks that the artifact
    // matches this engine's version and configuration. Whoever could forge
    // these bytes already controls the worker executable, and so the host.
    #[allow(unsafe_code)]
    let module = unsafe { Module::deserialize(engine, artifact) };
    module.map_err(|e| Error::Setup(format!("loading compiled artifact: {e:#}")))
}
