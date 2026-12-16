//! Out-of-process runs: [`Sandbox::run_isolated`].
//!
//! `compile_isolated` keeps a hostile *compile* out of the host. This keeps
//! the whole run out: a worker process (your own program, which calls
//! [`crate::compile_worker`] first in `main`) confines itself with the OS
//! (see `confine.rs`), compiles and runs the module under the same policy,
//! and reports back over a pipe. If a Wasmtime or Cranelift bug lets the
//! guest out of its linear memory, it lands in a confined, disposable
//! process instead of the host; the host sees
//! [`IsolatedOutcome::WorkerDied`] or a wrong result, not a corrupted heap.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::error::{Error, ViolationKind};
use crate::policy::Policy;
use crate::sandbox::{Outcome, Sandbox};
use crate::wire::{self, Reader, Writer};

/// Prefix of the request and of the report, so a program that is not a
/// worker (or is a different version) is noticed.
const REQUEST_MAGIC: &[u8] = b"hostbound-run-v1\n";
const REPORT_MAGIC: &[u8] = b"hostbound-report-v1\n";
/// Memory a Windows worker may commit on top of the policy's budget: the
/// runtime, compiled code and Cranelift's working memory.
#[cfg(windows)]
const WORKER_OVERHEAD: u64 = 512 * 1024 * 1024;
/// Extra wall time over compile timeout plus run timeout before the parent
/// kills the worker.
const KILL_GRACE: Duration = Duration::from_secs(2);
/// Stderr kept from a worker that died, for the error message.
const STDERR_KEEP: u64 = 16 * 1024;

/// How an isolated run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IsolatedOutcome {
    /// The guest returned or called `proc_exit`.
    Exited(i32),
    /// A policy limit stopped the guest; `message` is the violation's text.
    Violation {
        /// Which limit.
        kind: ViolationKind,
        /// The violation as text, with its numbers.
        message: String,
    },
    /// The guest trapped.
    Trap(String),
    /// The module was rejected before running: invalid, too large, or an
    /// import the policy does not grant (also reported as `Violation`).
    Rejected(String),
    /// The worker process ended without a report: it crashed, was killed by
    /// the OS (a confinement or memory limit), or was killed at the
    /// deadline. A guest that escaped Wasmtime would most likely end here.
    WorkerDied(String),
}

/// Result of [`Sandbox::run_isolated`].
#[derive(Debug, Clone)]
pub struct IsolatedReport {
    /// How the run ended.
    pub outcome: IsolatedOutcome,
    /// Captured stdout, at most `stdout_limit_bytes`.
    pub stdout: Vec<u8>,
    /// Captured stderr, at most `stderr_limit_bytes`.
    pub stderr: Vec<u8>,
    /// Fuel the guest used.
    pub fuel_consumed: u64,
    /// Highest number of budget bytes in use.
    pub peak_budget_bytes: u64,
    /// Wall time of the whole isolated run, including starting the worker
    /// (taking a waiting one with [`Sandbox::run_isolated_with`]) and
    /// compiling.
    pub elapsed: Duration,
    /// The OS confinement that was in force, such as `"seccomp"`,
    /// `"landlock"` or `"job object"`. Empty means only the process boundary.
    pub confinement: Vec<String>,
}

impl<T: Send + 'static> Sandbox<T> {
    /// Compiles and runs `bytes` in a confined worker process, so a bug in
    /// Wasmtime or Cranelift reaches that process, not this one.
    ///
    /// `worker` is the program to start, usually [`std::env::current_exe`];
    /// it must call [`crate::compile_worker`] first in `main`. The worker
    /// gets this sandbox's policy and runs with its limits. `compile_timeout`
    /// is the time allowed for compiling: the parent kills the worker at
    /// `compile_timeout + timeout_ms + 2 s` and reports
    /// [`IsolatedOutcome::WorkerDied`].
    ///
    /// Host functions cannot cross the process boundary, so the policy must
    /// not grant any (`allowed_host_imports` empty). `compile_cache` is
    /// ignored in the worker. Accepts binary Wasm or WAT.
    pub fn run_isolated(
        &self,
        bytes: &[u8],
        entry: &str,
        stdin: &[u8],
        worker: &Path,
        compile_timeout: Duration,
    ) -> Result<IsolatedReport, Error> {
        self.run_in_worker(bytes, entry, stdin, compile_timeout, || {
            spawn_worker(worker)
        })
    }

    /// Like [`Sandbox::run_isolated`], but in a worker that `workers` started
    /// ahead of time, so the run does not wait for a process to start. Each
    /// worker still runs one guest and exits; see [`RunWorkers`].
    pub fn run_isolated_with(
        &self,
        bytes: &[u8],
        entry: &str,
        stdin: &[u8],
        workers: &RunWorkers,
        compile_timeout: Duration,
    ) -> Result<IsolatedReport, Error> {
        self.run_in_worker(bytes, entry, stdin, compile_timeout, || workers.take())
    }

    fn run_in_worker(
        &self,
        bytes: &[u8],
        entry: &str,
        stdin: &[u8],
        compile_timeout: Duration,
        start_worker: impl FnOnce() -> std::io::Result<Child>,
    ) -> Result<IsolatedReport, Error> {
        let policy = &self.policy;
        if !policy.allowed_host_imports.is_empty() {
            return Err(Error::Setup(
                "run_isolated: host functions cannot run in a worker process; remove allowed_host_imports".into(),
            ));
        }
        if bytes.len() > policy.max_module_bytes {
            return Ok(rejected(format!(
                "module is {} bytes, over the {}-byte limit",
                bytes.len(),
                policy.max_module_bytes
            )));
        }
        // The worker's charges are invisible here, so hold its whole budget.
        let _reserved = match &self.shared_budget {
            Some(shared) => match Reservation::take(shared, policy.memory_budget_bytes) {
                Ok(r) => Some(r),
                Err(v) => {
                    let mut report = rejected(v.to_string());
                    report.outcome = IsolatedOutcome::Violation {
                        kind: v.kind(),
                        message: v.to_string(),
                    };
                    return Ok(report);
                }
            },
            None => None,
        };
        let mut req = Writer::default();
        req.0.extend_from_slice(REQUEST_MAGIC);
        wire::write_policy(&mut req, policy).map_err(Error::Setup)?;
        req.str(entry).bytes(stdin).bytes(bytes);

        let start = Instant::now();
        let setup = |what: &str, e: std::io::Error| Error::Setup(format!("run worker {what}: {e}"));
        let mut child = start_worker().map_err(|e| setup("start", e))?;

        let mut confinement = Vec::new();
        // The worker blocks reading its request, so it does nothing before it
        // is in the job.
        #[cfg(windows)]
        let _job = {
            let limit = policy.memory_budget_bytes.saturating_add(WORKER_OVERHEAD);
            match crate::confine::Job::confine(&child, usize::try_from(limit).unwrap_or(usize::MAX))
            {
                Ok(job) => {
                    confinement.push("job object".to_owned());
                    Some(job)
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::Setup(format!("run worker job object: {e}")));
                }
            }
        };

        let mut stdin_pipe = child.stdin.take();
        let feeder = std::thread::spawn(move || {
            if let Some(s) = stdin_pipe.as_mut() {
                let _ = s.write_all(&req.0);
            }
        });
        let mut out_pipe = child.stdout.take();
        // Tells the waiting thread that the worker closed its report pipe,
        // which it does when it exits.
        let (closed_tx, closed_rx) = mpsc::channel::<()>();
        let reader = std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(s) = out_pipe.as_mut() {
                let _ = s.read_to_end(&mut v);
            }
            let _ = closed_tx.send(());
            v
        });
        let mut err_pipe = child.stderr.take();
        let err_reader = std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(s) = err_pipe.as_mut() {
                let _ = s.take(STDERR_KEEP).read_to_end(&mut v);
            }
            v
        });

        let deadline =
            start + compile_timeout + Duration::from_millis(policy.timeout_ms) + KILL_GRACE;
        let status =
            match closed_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Err(RecvTimeoutError::Timeout) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    None
                }
                // The report pipe is closed: the worker is exiting. A worker that
                // closed it early and kept running is still killed at the deadline.
                _ => exit_status_by(&mut child, deadline).map_err(|e| setup("wait", e))?,
            };
        let _ = feeder.join();
        let out = reader.join().unwrap_or_default();
        let err = err_reader.join().unwrap_or_default();
        let elapsed = start.elapsed();

        let died = |why: String| IsolatedReport {
            outcome: IsolatedOutcome::WorkerDied(why),
            stdout: Vec::new(),
            stderr: Vec::new(),
            fuel_consumed: 0,
            peak_budget_bytes: 0,
            elapsed,
            confinement: confinement.clone(),
        };
        let Some(status) = status else {
            return Ok(died(format!(
                "killed at the {:?} deadline",
                deadline - start
            )));
        };
        let Some(body) = out.strip_prefix(REPORT_MAGIC) else {
            if out.is_empty() && status.success() {
                return Err(Error::Setup("run worker wrote nothing: does the worker program call `hostbound::compile_worker()` first in main?".into()));
            }
            let msg = String::from_utf8_lossy(&err).trim().to_owned();
            return Ok(died(if msg.is_empty() {
                format!("exited with {status}")
            } else {
                format!("exited with {status}: {msg}")
            }));
        };
        let mut report = read_report(body, elapsed)
            .map_err(|e| Error::Setup(format!("run worker report: {e}")))?;
        confinement.append(&mut report.confinement);
        report.confinement = confinement;
        Ok(report)
    }
}

/// Bytes held in a shared budget until dropped.
/// Starts a run worker: `worker` with the environment that makes
/// [`crate::compile_worker`] serve one run. It blocks reading its request.
fn spawn_worker(worker: &Path) -> std::io::Result<Child> {
    Command::new(worker)
        .env(crate::isolated::WORKER_ENV, crate::isolated::RUN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// Waits for `child` to exit, killing it at `deadline`. `None` means killed.
fn exit_status_by(
    child: &mut Child,
    deadline: Instant,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Run workers started ahead of time, for [`Sandbox::run_isolated_with`].
///
/// Starting a worker process is most of the cost of a small isolated run
/// (several milliseconds, more on Windows). `RunWorkers` keeps `ready`
/// workers started and waiting for a request. A run takes one and a
/// replacement starts in the background, so the next run finds one ready.
///
/// Each worker still serves exactly one run and then exits, so no state
/// passes from one guest to the next. A waiting worker has only started: it
/// confines itself (Landlock and seccomp on Linux) after it reads its
/// request, and on Windows it is put in its Job Object when it is taken,
/// before the request is sent. Waiting workers are killed when `RunWorkers`
/// is dropped.
pub struct RunWorkers {
    program: PathBuf,
    ready: usize,
    pool: Arc<Mutex<WaitingWorkers>>,
}

struct WaitingWorkers {
    children: Vec<Child>,
    closed: bool,
}

impl std::fmt::Debug for RunWorkers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunWorkers")
            .field("program", &self.program)
            .field("ready", &self.ready)
            .finish_non_exhaustive()
    }
}

impl RunWorkers {
    /// Starts `ready` workers running `program`, usually
    /// [`std::env::current_exe`]; it must call [`crate::compile_worker`] first
    /// in `main`.
    pub fn new(program: impl Into<PathBuf>, ready: usize) -> Result<Self, Error> {
        if ready == 0 {
            return Err(Error::Setup(
                "RunWorkers: `ready` must be at least 1".into(),
            ));
        }
        let program = program.into();
        let mut children = Vec::with_capacity(ready);
        for _ in 0..ready {
            match spawn_worker(&program) {
                Ok(child) => children.push(child),
                Err(e) => {
                    for mut c in children {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    return Err(Error::Setup(format!("run worker start: {e}")));
                }
            }
        }
        Ok(Self {
            program,
            ready,
            pool: Arc::new(Mutex::new(WaitingWorkers {
                children,
                closed: false,
            })),
        })
    }

    /// A waiting worker, or a new one if none is waiting. Starts a
    /// replacement in the background either way.
    fn take(&self) -> std::io::Result<Child> {
        let waiting = {
            let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
            let mut found = None;
            while let Some(mut child) = pool.children.pop() {
                // A worker that already exited (killed from outside) is no use.
                if matches!(child.try_wait(), Ok(None)) {
                    found = Some(child);
                    break;
                }
                let _ = child.wait();
            }
            found
        };
        self.refill();
        match waiting {
            Some(child) => Ok(child),
            None => spawn_worker(&self.program),
        }
    }

    fn refill(&self) {
        let program = self.program.clone();
        let pool = Arc::clone(&self.pool);
        let ready = self.ready;
        std::thread::spawn(move || {
            let Ok(mut child) = spawn_worker(&program) else {
                return;
            };
            let mut pool = pool.lock().unwrap_or_else(PoisonError::into_inner);
            if pool.closed || pool.children.len() >= ready {
                drop(pool);
                let _ = child.kill();
                let _ = child.wait();
            } else {
                pool.children.push(child);
            }
        });
    }
}

impl Drop for RunWorkers {
    fn drop(&mut self) {
        let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        pool.closed = true;
        for mut child in pool.children.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Reservation<'a> {
    shared: &'a crate::SharedBudget,
    bytes: u64,
}

impl<'a> Reservation<'a> {
    fn take(shared: &'a crate::SharedBudget, bytes: u64) -> Result<Self, crate::error::Violation> {
        shared.charge(bytes)?;
        Ok(Self { shared, bytes })
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.shared.release(self.bytes);
    }
}

fn rejected(msg: String) -> IsolatedReport {
    IsolatedReport {
        outcome: IsolatedOutcome::Rejected(msg),
        stdout: Vec::new(),
        stderr: Vec::new(),
        fuel_consumed: 0,
        peak_budget_bytes: 0,
        elapsed: Duration::ZERO,
        confinement: Vec::new(),
    }
}

fn read_report(body: &[u8], elapsed: Duration) -> Result<IsolatedReport, String> {
    let mut r = Reader(body);
    let outcome = match r.u8()? {
        0 => IsolatedOutcome::Exited(r.i32()?),
        1 => IsolatedOutcome::Violation {
            kind: wire::kind_from_u8(r.u8()?)?,
            message: r.str()?,
        },
        2 => IsolatedOutcome::Trap(r.str()?),
        3 => IsolatedOutcome::Rejected(r.str()?),
        t => return Err(format!("unknown outcome {t}")),
    };
    let stdout = r.bytes()?;
    let stderr = r.bytes()?;
    let fuel_consumed = r.u64()?;
    let peak_budget_bytes = r.u64()?;
    let _worker_elapsed = wire::duration(&mut r)?;
    let confinement = (0..r.usize()?).map(|_| r.str()).collect::<Result<_, _>>()?;
    r.end()?;
    Ok(IsolatedReport {
        outcome,
        stdout,
        stderr,
        fuel_consumed,
        peak_budget_bytes,
        elapsed,
        confinement,
    })
}

/// Worker side: read the request, confine, compile, run, report.
pub(crate) fn worker() -> Result<(), String> {
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    let body = input
        .strip_prefix(REQUEST_MAGIC)
        .ok_or("not a run request (different hostbound versions?)")?;
    let mut r = Reader(body);
    let mut policy: Policy = wire::read_policy(&mut r)?;
    let entry = r.str()?;
    let stdin = r.bytes()?;
    let module = r.bytes()?;
    r.end()?;
    // The cache lives outside the preopens, which Landlock now hides.
    policy.compile_cache = false;

    let confinement = crate::confine::confine_self(&policy);

    let mut w = Writer::default();
    w.0.extend_from_slice(REPORT_MAGIC);
    let sandbox: Sandbox = Sandbox::new(policy).map_err(|e| e.to_string())?;
    let compiled = sandbox.compile(&module);
    match compiled {
        Err(Error::Violation(v)) => {
            w.u8(1).u8(wire::kind_to_u8(v.kind())).str(&v.to_string());
            empty_tail(&mut w, &confinement);
        }
        Err(e) => {
            w.u8(3).str(&e.to_string());
            empty_tail(&mut w, &confinement);
        }
        Ok(m) => {
            let rep = sandbox
                .run(&m, &entry, &stdin, ())
                .map_err(|e| e.to_string())?;
            match &rep.outcome {
                Outcome::Exited(c) => w.u8(0).i32(*c),
                Outcome::Violation(v) => w.u8(1).u8(wire::kind_to_u8(v.kind())).str(&v.to_string()),
                Outcome::Trap(t) => w.u8(2).str(t),
            };
            w.bytes(&rep.stdout)
                .bytes(&rep.stderr)
                .u64(rep.fuel_consumed)
                .u64(rep.peak_budget_bytes)
                .u64(u64::try_from(rep.elapsed.as_nanos()).unwrap_or(u64::MAX));
            confinement_tail(&mut w, &confinement);
        }
    }
    let mut out = std::io::stdout().lock();
    out.write_all(&w.0)
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

fn empty_tail(w: &mut Writer, confinement: &[String]) {
    w.bytes(b"").bytes(b"").u64(0).u64(0).u64(0);
    confinement_tail(w, confinement);
}

fn confinement_tail(w: &mut Writer, confinement: &[String]) {
    w.usize(confinement.len());
    for c in confinement {
        w.str(c);
    }
}
