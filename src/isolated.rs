//! Out-of-process compilation ([`Sandbox::compile_isolated`]).
//!
//! Cranelift compilation runs on the calling thread and cannot be cancelled
//! (wasmtime#15466), so a hostile module can hold the host for as long as
//! compiling it takes. Here a worker process compiles instead. The parent kills
//! it at the deadline and loads the precompiled artifact from the worker's
//! stdout pipe.
//!
//! [`CompileWorker`] keeps one worker alive across compiles, which saves
//! starting a process each time.
//!
//! [`Sandbox::compile_isolated`]: crate::Sandbox::compile_isolated

use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use wasmtime::{Engine, Module};

use crate::error::{Error, Violation};
use crate::sandbox::CodeSpec;

/// Set in the worker's environment to the engine settings that change compiled
/// code ([`CodeSpec::to_env`]: the guest's stack limit, then options); with
/// a `serve:` prefix, the worker compiles a stream of modules (see
/// [`CompileWorker`]).
pub(crate) const WORKER_ENV: &str = "HOSTBOUND_COMPILE_WORKER";
const SERVE: &str = "serve:";
/// Value of [`WORKER_ENV`] for a run worker ([`crate::Sandbox::run_isolated`]).
pub(crate) const RUN: &str = "run";
/// First bytes of every artifact the worker writes, so a program that is not
/// a worker cannot be mistaken for one.
const MAGIC: &[u8] = b"hostbound-artifact-v1\n";

/// Turns this process into a compile worker when the parent asked for one.
///
/// Call this first in `main` of any program passed to
/// [`Sandbox::compile_isolated`](crate::Sandbox::compile_isolated),
/// [`CompileWorker`] or [`Sandbox::run_isolated`](crate::Sandbox::run_isolated).
/// In a normal run it returns immediately. In a worker run it reads its
/// request from stdin, writes the artifact (or, for `run_isolated`, the run
/// report) to stdout and exits without returning.
pub fn compile_worker() {
    let Ok(value) = std::env::var(WORKER_ENV) else {
        return;
    };
    if value == RUN {
        let code = match crate::isolated_run::worker() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("hostbound run worker: {e}");
                1
            }
        };
        std::process::exit(code);
    }
    let (serve, spec) = match value.strip_prefix(SERVE) {
        Some(rest) => (true, rest),
        None => (false, value.as_str()),
    };
    let Some(spec) = CodeSpec::parse(spec) else {
        return;
    };
    let result = if serve {
        serve_worker(spec)
    } else {
        worker(spec)
    };
    let code = match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("hostbound compile worker: {e}");
            1
        }
    };
    std::process::exit(code);
}

fn worker(spec: CodeSpec) -> Result<(), String> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let engine = crate::sandbox::engine_for(spec, false).map_err(|e| e.to_string())?;
    let artifact = engine
        .precompile_module(&bytes)
        .map_err(|e| format!("{e:#}"))?;
    let mut out = std::io::stdout().lock();
    out.write_all(MAGIC)
        .and_then(|()| out.write_all(&artifact))
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

/// Worker side of [`CompileWorker`]: writes MAGIC, then answers each request
/// (`u64` LE length + module bytes) with a status byte (0 = artifact,
/// 1 = error message), a `u64` LE length and the payload. Exits at EOF.
fn serve_worker(spec: CodeSpec) -> Result<(), String> {
    let engine = crate::sandbox::engine_for(spec, false).map_err(|e| e.to_string())?;
    let mut input = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    out.write_all(MAGIC)
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())?;
    loop {
        let mut len = [0u8; 8];
        match input.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.to_string()),
        }
        let len = usize::try_from(u64::from_le_bytes(len)).map_err(|e| e.to_string())?;
        let mut bytes = vec![0u8; len];
        input.read_exact(&mut bytes).map_err(|e| e.to_string())?;
        let (status, payload) = match engine.precompile_module(&bytes) {
            Ok(artifact) => (0u8, artifact),
            Err(e) => (1u8, format!("{e:#}").into_bytes()),
        };
        out.write_all(&[status])
            .and_then(|()| out.write_all(&(payload.len() as u64).to_le_bytes()))
            .and_then(|()| out.write_all(&payload))
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string())?;
    }
}

/// A compile worker process that stays alive between
/// [`Sandbox::compile_isolated_with`](crate::Sandbox::compile_isolated_with)
/// calls, so each compile skips starting a process (about 5 ms on Linux and
/// 13 ms on Windows in this crate's benchmarks).
///
/// The worker is started on first use and replaced after `max_compiles`
/// compiles, after a compile misses its deadline (the worker is killed), and
/// after it exits. Compiles through one `CompileWorker` run one at a time.
///
/// **Trade-off.** One worker compiles several untrusted modules in turn. A
/// module that exploits a Cranelift bug could take over the worker and change
/// the code it produces for the modules compiled after it, which the host then
/// loads. Wasmtime checks only that an artifact matches the engine's version
/// and settings. With a fresh worker per compile
/// ([`Sandbox::compile_isolated`](crate::Sandbox::compile_isolated)), such a
/// module can affect only its own artifact. When modules come from different
/// sources, keep `max_compiles` small or use one `CompileWorker` per source.
pub struct CompileWorker {
    program: PathBuf,
    max_compiles: u32,
    running: Mutex<Option<Running>>,
}

struct Running {
    child: Child,
    stdin: ChildStdin,
    replies: Receiver<Reply>,
    spec: CodeSpec,
    compiles: u32,
}

enum Reply {
    Artifact(Vec<u8>),
    Failed(String),
    NotWorker,
}

impl CompileWorker {
    /// `program` is started as the worker, usually [`std::env::current_exe`];
    /// it must call [`compile_worker`] first in `main`. `max_compiles` (at
    /// least 1) is how many modules one process compiles before it is
    /// replaced.
    pub fn new(program: impl Into<PathBuf>, max_compiles: u32) -> Self {
        Self {
            program: program.into(),
            max_compiles: max_compiles.max(1),
            running: Mutex::new(None),
        }
    }

    pub(crate) fn compile(
        &self,
        bytes: &[u8],
        spec: CodeSpec,
        timeout: Duration,
    ) -> Result<Vec<u8>, Error> {
        let deadline = Instant::now() + timeout;
        let mut slot = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let reuse = slot
            .as_ref()
            .is_some_and(|r| r.spec == spec && r.compiles < self.max_compiles);
        if !reuse {
            *slot = None; // Drop kills the old worker.
            *slot = Some(Running::start(&self.program, spec)?);
        }
        let Some(running) = slot.as_mut() else {
            return Err(Error::Setup("compile worker not started".into()));
        };
        running.compiles += 1;
        let request = (bytes.len() as u64)
            .to_le_bytes()
            .into_iter()
            .chain(bytes.iter().copied())
            .collect::<Vec<u8>>();
        if running
            .stdin
            .write_all(&request)
            .and_then(|()| running.stdin.flush())
            .is_err()
        {
            *slot = None;
            return Err(Error::Setup(
                "compile worker exited before taking the module; does the worker program call `hostbound::compile_worker()` first in main?".into(),
            ));
        }
        let wait = deadline.saturating_duration_since(Instant::now());
        match running.replies.recv_timeout(wait) {
            Ok(Reply::Artifact(a)) => Ok(a),
            Ok(Reply::Failed(msg)) => Err(Error::InvalidModule(msg)),
            Ok(Reply::NotWorker) => {
                *slot = None;
                Err(Error::Setup("compile worker output is not an artifact: does the worker program call `hostbound::compile_worker()` first in main?".into()))
            }
            Err(RecvTimeoutError::Timeout) => {
                *slot = None;
                Err(Violation::CompileTimeout {
                    limit_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                }
                .into())
            }
            Err(RecvTimeoutError::Disconnected) => {
                *slot = None;
                Err(Error::InvalidModule(
                    "compile worker exited while compiling".into(),
                ))
            }
        }
    }
}

impl Running {
    fn start(program: &Path, spec: CodeSpec) -> Result<Self, Error> {
        let mut child = Command::new(program)
            .env(WORKER_ENV, format!("{SERVE}{}", spec.to_env()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| Error::Setup(format!("compile worker start: {e}")))?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Setup("compile worker pipes".into()));
        };
        let (tx, replies) = channel();
        // Reads replies as they come, so the parent can wait with a deadline.
        // Ends when the worker's stdout closes (exit or kill).
        std::thread::spawn(move || {
            let mut out = BufReader::new(stdout);
            let mut magic = vec![0u8; MAGIC.len()];
            if out.read_exact(&mut magic).is_err() || magic != MAGIC {
                let _ = tx.send(Reply::NotWorker);
                return;
            }
            loop {
                let mut head = [0u8; 9];
                if out.read_exact(&mut head).is_err() {
                    return;
                }
                let mut len = [0u8; 8];
                len.copy_from_slice(&head[1..]);
                let Ok(len) = usize::try_from(u64::from_le_bytes(len)) else {
                    return;
                };
                let mut payload = Vec::new();
                if (&mut out)
                    .take(len as u64)
                    .read_to_end(&mut payload)
                    .is_err()
                    || payload.len() != len
                {
                    return;
                }
                let reply = if head[0] == 0 {
                    Reply::Artifact(payload)
                } else {
                    Reply::Failed(String::from_utf8_lossy(&payload).into_owned())
                };
                if tx.send(reply).is_err() {
                    return;
                }
            }
        });
        Ok(Self {
            child,
            stdin,
            replies,
            spec,
            compiles: 0,
        })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for CompileWorker {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.running.lock() {
            *slot = None;
        }
    }
}

/// Runs `worker` on `bytes` and returns the artifact.
pub(crate) fn compile(
    worker: &Path,
    bytes: &[u8],
    spec: CodeSpec,
    timeout: Duration,
) -> Result<Vec<u8>, Error> {
    let setup = |what: &str, e: std::io::Error| Error::Setup(format!("compile worker {what}: {e}"));
    let mut child = Command::new(worker)
        .env(WORKER_ENV, spec.to_env())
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
