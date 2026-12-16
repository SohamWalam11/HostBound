//! Python bindings for hostbound.
//!
//! ```python
//! import hostbound
//! r = hostbound.run(wat_or_wasm_bytes, stdin=b"hi", fuel=10_000_000, timeout_ms=1000)
//! r.status, r.exit_code, r.stdout, r.fuel_consumed
//! ```

use std::borrow::Cow;

use hostbound_core::{Error, Outcome, Policy, RunReport, Sandbox, infer};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

/// Run untrusted WebAssembly with hard limits on fuel, time and memory.
#[pymodule]
mod hostbound {
    #[pymodule_export]
    use super::{RunResult, default_policy, inspect, run};

    use pyo3::prelude::*;

    #[pymodule_init]
    fn init(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add("__version__", env!("CARGO_PKG_VERSION"))
    }
}

/// The outcome of one run.
#[pyclass(frozen, get_all, module = "hostbound")]
struct RunResult {
    /// `"exited"`, `"stopped"` (a policy limit) or `"trapped"`.
    status: &'static str,
    /// The guest's exit code, or `None` if it was stopped or trapped.
    exit_code: Option<i32>,
    /// What happened, in words (which limit, which trap).
    detail: String,
    stdout: Py<PyBytes>,
    stderr: Py<PyBytes>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    fuel_consumed: u64,
    /// Peak of the shared memory budget: guest memory, tables, host charges.
    peak_memory_bytes: u64,
    elapsed_ms: f64,
}

#[pymethods]
impl RunResult {
    /// `True` when the guest exited with code 0.
    #[getter]
    fn ok(&self) -> bool {
        self.exit_code == Some(0)
    }

    /// Python syntax: `status='exited'`, `exit_code=0` or `exit_code=None`.
    fn __repr__(&self) -> String {
        let exit_code = self
            .exit_code
            .map_or_else(|| "None".to_owned(), |code| code.to_string());
        format!(
            "RunResult(status='{}', exit_code={}, fuel_consumed={}, peak_memory_bytes={}, elapsed_ms={:.1})",
            self.status, exit_code, self.fuel_consumed, self.peak_memory_bytes, self.elapsed_ms
        )
    }
}

/// Module bytes, or WAT text.
fn module_bytes(module: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(text) = module.extract::<String>() {
        return wat::parse_str(&text).map_err(|e| PyValueError::new_err(format!("WAT: {e}")));
    }
    let bytes: Cow<'_, [u8]> = module.extract().map_err(|_| {
        PyValueError::new_err("module must be bytes (a .wasm file) or str (WebAssembly text)")
    })?;
    Ok(bytes.into_owned())
}

fn policy_error(e: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(e.to_string())
}

fn run_error(e: Error) -> PyErr {
    match e {
        Error::InvalidModule(_) | Error::Policy(_) | Error::Violation(_) | Error::Entry(_) => {
            PyValueError::new_err(e.to_string())
        }
        _ => PyRuntimeError::new_err(e.to_string()),
    }
}

/// Builds the policy: `policy` (TOML) or the strict default with WASI
/// stdio, then the keyword limits.
fn build_policy(
    policy: Option<&str>,
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    memory_mib: Option<u64>,
    args: Option<Vec<String>>,
    env: Option<Vec<(String, String)>>,
) -> PyResult<Policy> {
    let mut p = match policy {
        Some(text) => toml::from_str::<Policy>(text).map_err(policy_error)?,
        None => {
            let mut p = Policy::default();
            p.enable_wasi();
            p
        }
    };
    if let Some(f) = fuel {
        p.fuel = f;
    }
    if let Some(t) = timeout_ms {
        p.timeout_ms = t;
    }
    if let Some(m) = memory_mib {
        p.memory_budget_bytes = m.saturating_mul(1024 * 1024);
    }
    if args.is_some() || env.is_some() {
        let wasi = p.wasi.as_mut().ok_or_else(|| {
            PyValueError::new_err("args and env need WASI, which the policy disables")
        })?;
        if let Some(a) = args {
            wasi.args = std::iter::once("guest".to_owned()).chain(a).collect();
        }
        if let Some(e) = env {
            wasi.env = e;
        }
    }
    p.validate().map_err(policy_error)?;
    Ok(p)
}

fn to_result(py: Python<'_>, r: RunReport<()>) -> RunResult {
    let (status, exit_code, detail) = match &r.outcome {
        Outcome::Exited(c) => ("exited", Some(*c), format!("exited with code {c}")),
        Outcome::Violation(v) => ("stopped", None, format!("stopped by policy: {v}")),
        Outcome::Trap(t) => ("trapped", None, format!("trapped: {t}")),
    };
    RunResult {
        status,
        exit_code,
        detail,
        stdout: PyBytes::new(py, &r.stdout).unbind(),
        stderr: PyBytes::new(py, &r.stderr).unbind(),
        stdout_truncated: r.stdout_truncated,
        stderr_truncated: r.stderr_truncated,
        fuel_consumed: r.fuel_consumed,
        peak_memory_bytes: r.peak_budget_bytes,
        elapsed_ms: r.elapsed.as_secs_f64() * 1000.0,
    }
}

/// Run a WebAssembly module (WASI preview 1) or WASI 0.2 component.
///
/// `module` is the `.wasm` bytes or WebAssembly text. By default WASI gives
/// the guest stdio only: no files, no network, no environment. `policy` is a
/// hostbound policy in TOML (see `default_policy()`); the keyword limits
/// override its fields.
///
/// A guest that breaks a limit is stopped and reported in the result
/// (`status == "stopped"`); it does not raise. Raises `ValueError` for an
/// invalid module or policy, or imports the policy does not grant.
///
/// The GIL is released while the guest runs.
#[pyfunction]
#[pyo3(signature = (module, *, stdin=None, args=None, env=None, entry="_start", fuel=None, timeout_ms=None, memory_mib=None, policy=None))]
#[allow(clippy::too_many_arguments)]
fn run(
    py: Python<'_>,
    module: &Bound<'_, PyAny>,
    stdin: Option<Cow<'_, [u8]>>,
    args: Option<Vec<String>>,
    env: Option<Vec<(String, String)>>,
    entry: &str,
    fuel: Option<u64>,
    timeout_ms: Option<u64>,
    memory_mib: Option<u64>,
    policy: Option<&str>,
) -> PyResult<RunResult> {
    let bytes = module_bytes(module)?;
    let stdin = stdin.map(Cow::into_owned).unwrap_or_default();
    let policy = build_policy(policy, fuel, timeout_ms, memory_mib, args, env)?;
    let entry = entry.to_owned();
    let report = py.detach(move || -> Result<RunReport<()>, Error> {
        let sandbox: Sandbox = Sandbox::new(policy)?;
        if is_component(&bytes) {
            let c = sandbox.compile_component(&bytes)?;
            sandbox.run_component(&c, &stdin, ())
        } else {
            let m = sandbox.compile(&bytes)?;
            sandbox.run(&m, &entry, &stdin, ())
        }
    });
    Ok(to_result(py, report.map_err(run_error)?))
}

/// What a module imports, grouped by capability, and the least-privilege
/// policy (TOML) that admits it. Nothing is run.
///
/// Returns a dict with `component`, `capabilities`, `imports` (a list of
/// `(capability, import)`), `notes` and `policy`.
#[pyfunction]
fn inspect<'py>(py: Python<'py>, module: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let bytes = module_bytes(module)?;
    let caps = infer::capabilities(&bytes).map_err(run_error)?;
    let policy = toml::to_string_pretty(&caps.policy()).map_err(policy_error)?;
    let d = pyo3::types::PyDict::new(py);
    d.set_item("component", caps.component)?;
    d.set_item(
        "capabilities",
        caps.classes()
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>(),
    )?;
    d.set_item(
        "imports",
        caps.requirements
            .iter()
            .map(|r| (r.capability.as_str(), r.import.clone()))
            .collect::<Vec<_>>(),
    )?;
    d.set_item("notes", caps.notes())?;
    d.set_item("policy", policy)?;
    Ok(d.into_any())
}

/// The default policy as TOML: the strict profile with WASI stdio enabled,
/// which is what `run` uses when no `policy` is given.
#[pyfunction]
fn default_policy() -> PyResult<String> {
    let mut p = Policy::default();
    p.enable_wasi();
    toml::to_string_pretty(&p).map_err(policy_error)
}

/// A component's header has layer 1 where a core module has version 1.
fn is_component(bytes: &[u8]) -> bool {
    bytes.get(6..8) == Some(&[1, 0])
}
