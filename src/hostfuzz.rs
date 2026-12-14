//! Fuzzing host functions with hostile guests: [`Sandbox::fuzz_host_fns`].
//!
//! Each case is a small guest that imports one registered host function and
//! calls it several times with arguments chosen to break careless hosts:
//! zero, -1, the type's extremes, the last bytes of the guest's memory, page
//! boundaries, and NaN and infinities for floats. A host function may refuse
//! any of them (trap, violation): that is correct. A finding is a host that
//! panics, or that keeps running long past the policy's deadline (it blocks,
//! which the timeout cannot preempt).

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use wasmtime::{Extern, Store, ValType};
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;

use crate::error::Error;
use crate::policy::is_wasi_module;
use crate::sandbox::Sandbox;

/// Calls per generated guest.
const CALLS_PER_CASE: usize = 4;
/// Extra time over the policy's timeout before a run counts as overrunning.
const OVERRUN_GRACE: Duration = Duration::from_millis(250);

/// What a host function did wrong under fuzzing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostFuzzIssue {
    /// The host function panicked. In a host without `panic = "unwind"`,
    /// this aborts the process.
    Panic(String),
    /// The run took this long although the policy's timeout is shorter: the
    /// host function blocked, and nothing could stop it.
    Overran {
        /// How long the run took.
        elapsed: Duration,
        /// The policy's timeout.
        limit: Duration,
    },
}

/// One failing call sequence.
#[derive(Debug, Clone)]
pub struct HostFuzzFinding {
    /// Import module of the host function.
    pub module: String,
    /// Import name of the host function.
    pub name: String,
    /// The arguments of each call in the case, as WAT constants, in order.
    pub calls: Vec<Vec<String>>,
    /// What went wrong.
    pub issue: HostFuzzIssue,
}

/// Result of [`Sandbox::fuzz_host_fns`].
#[derive(Debug, Clone, Default)]
pub struct HostFuzzReport {
    /// Host functions that were fuzzed, as `(module, name)`.
    pub fuzzed: Vec<(String, String)>,
    /// Host functions that were not fuzzed, and why.
    pub skipped: Vec<(String, String, &'static str)>,
    /// Guests run in total.
    pub cases: usize,
    /// Failures, at most one per host function (the first found).
    pub findings: Vec<HostFuzzFinding>,
}

impl HostFuzzReport {
    /// `true` when no host function panicked or overran.
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }
}

impl fmt::Display for HostFuzzReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "host function fuzzing: {} function(s), {} guest(s), {} finding(s)",
            self.fuzzed.len(),
            self.cases,
            self.findings.len()
        )?;
        for x in &self.findings {
            let issue = match &x.issue {
                HostFuzzIssue::Panic(m) => format!("panicked: {m}"),
                HostFuzzIssue::Overran { elapsed, limit } => {
                    format!("ran {elapsed:?} with a {limit:?} timeout (blocks?)")
                }
            };
            writeln!(f, "  FAIL {}::{} {issue}", x.module, x.name)?;
            for (i, args) in x.calls.iter().enumerate() {
                writeln!(f, "       call {}: ({})", i + 1, args.join(", "))?;
            }
        }
        for (m, n, why) in &self.skipped {
            writeln!(f, "  skip {m}::{n}: {why}")?;
        }
        Ok(())
    }
}

/// SplitMix64: small, seedable, and the same on every platform.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[(self.next() % xs.len() as u64) as usize]
    }
}

/// The guest has one 64 KiB page; these hit its edges.
const I32_EDGES: &[i32] = &[
    0,
    1,
    -1,
    2,
    7,
    8,
    255,
    256,
    4096,
    65_519,
    65_535,
    65_536,
    65_537,
    131_072,
    i32::MAX,
    i32::MIN,
    -65_536,
];
const I64_EDGES: &[i64] = &[
    0,
    1,
    -1,
    65_535,
    65_536,
    u32::MAX as i64,
    1 << 32,
    i64::MAX,
    i64::MIN,
];
const F32_EDGES: &[f32] = &[
    0.0,
    -0.0,
    1.0,
    f32::NAN,
    f32::INFINITY,
    f32::NEG_INFINITY,
    f32::MAX,
    f32::MIN,
    f32::MIN_POSITIVE,
    1e-45,
    4_294_967_296.0,
];
const F64_EDGES: &[f64] = &[
    0.0,
    -0.0,
    1.0,
    f64::NAN,
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::MAX,
    f64::MIN,
    f64::MIN_POSITIVE,
    5e-324,
    18_446_744_073_709_551_616.0,
];

/// Parameter kinds and result type names of a host function.
type Signature = (Vec<Param>, Vec<String>);

#[derive(Clone, Copy)]
enum Param {
    I32,
    I64,
    F32,
    F64,
}

impl Param {
    fn of(t: &ValType) -> Option<Self> {
        match t {
            ValType::I32 => Some(Self::I32),
            ValType::I64 => Some(Self::I64),
            ValType::F32 => Some(Self::F32),
            ValType::F64 => Some(Self::F64),
            _ => None,
        }
    }

    fn wat_type(self) -> &'static str {
        match self {
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }

    /// An argument as a WAT expression (exact bits, NaN included) and as a
    /// readable label.
    fn arg(self, rng: &mut Rng) -> (String, String) {
        let edge = !rng.next().is_multiple_of(4);
        match self {
            Self::I32 => {
                let v = if edge {
                    rng.pick(I32_EDGES)
                } else {
                    rng.next() as i32
                };
                (format!("(i32.const {v})"), format!("i32 {v}"))
            }
            Self::I64 => {
                let v = if edge {
                    rng.pick(I64_EDGES)
                } else {
                    rng.next() as i64
                };
                (format!("(i64.const {v})"), format!("i64 {v}"))
            }
            Self::F32 => {
                let v = if edge {
                    rng.pick(F32_EDGES)
                } else {
                    f32::from_bits(rng.next() as u32)
                };
                (
                    format!("(f32.reinterpret_i32 (i32.const {}))", v.to_bits() as i32),
                    format!("f32 {v:?}"),
                )
            }
            Self::F64 => {
                let v = if edge {
                    rng.pick(F64_EDGES)
                } else {
                    f64::from_bits(rng.next())
                };
                (
                    format!("(f64.reinterpret_i64 (i64.const {}))", v.to_bits() as i64),
                    format!("f64 {v:?}"),
                )
            }
        }
    }
}

/// Bytes (36 of them) placed at the start and the end of the guest's memory: invalid
/// UTF-8, a NUL, path traversal, a format string, and very long and
/// negative-looking lengths.
const BAIT: &str = r#"\ff\fe\00../../etc/passwd\00%s%n%x\c3\28\ff\ff\ff\ff\80\00\00\00"#;

fn guest_wat(
    module: &str,
    name: &str,
    params: &[Param],
    results: &[String],
    calls: &[Vec<String>],
) -> String {
    let ps: Vec<&str> = params.iter().map(|p| p.wat_type()).collect();
    let sig = if results.is_empty() {
        String::new()
    } else {
        format!(" (result {})", results.join(" "))
    };
    let mut body = String::new();
    for args in calls {
        body.push_str("    (call $f ");
        body.push_str(&args.join(" "));
        body.push(')');
        for _ in results {
            body.push_str(" (drop)");
        }
        body.push('\n');
    }
    format!(
        r#"(module
  (import {module:?} {name:?} (func $f (param {params}){sig}))
  (memory (export "memory") 1)
  (data (i32.const 0) "{BAIT}")
  (data (i32.const 65500) "{BAIT}")
  (func (export "_start")
{body}  ))"#,
        params = ps.join(" "),
    )
}

impl<T: Send + 'static> Sandbox<T> {
    /// Runs every registered host function (see [`Sandbox::host_fn`]) from
    /// `cases` generated guests each, with hostile arguments, and reports
    /// panics and blocking. `data` builds the embedder state for each run.
    ///
    /// The same `seed` gives the same guests, so a finding can be replayed.
    /// Functions that the policy does not grant, or that take reference-type
    /// parameters, are skipped and listed in the report.
    ///
    /// A host function that blocks makes its case take as long as it blocks.
    /// Panics are caught with `catch_unwind`, so this needs
    /// `panic = "unwind"` (the default); the panic message is also printed
    /// by the panic hook.
    pub fn fuzz_host_fns(
        &self,
        cases: usize,
        seed: u64,
        mut data: impl FnMut() -> T,
    ) -> Result<HostFuzzReport, Error> {
        let mut report = HostFuzzReport::default();
        let mut rng = Rng(seed);
        let limit = Duration::from_millis(self.policy.timeout_ms);
        let targets: Vec<(String, String)> = self
            .provided
            .iter()
            .filter(|(m, _)| !is_wasi_module(m))
            .cloned()
            .collect();

        for (module, name) in targets {
            let key = (module.clone(), name.clone());
            if !self.policy.allowed_host_imports.contains(&key) {
                report
                    .skipped
                    .push((module, name, "not granted by the policy"));
                continue;
            }
            let Some((params, results)) = self.signature(&module, &name, data())? else {
                report
                    .skipped
                    .push((module, name, "takes a reference-type parameter"));
                continue;
            };
            report.fuzzed.push(key);
            for _ in 0..cases {
                let mut calls = Vec::with_capacity(CALLS_PER_CASE);
                let mut labels = Vec::with_capacity(CALLS_PER_CASE);
                for _ in 0..CALLS_PER_CASE {
                    let (exprs, names): (Vec<_>, Vec<_>) =
                        params.iter().map(|p| p.arg(&mut rng)).unzip();
                    calls.push(exprs);
                    labels.push(names);
                }
                let wat = guest_wat(&module, &name, &params, &results, &calls);
                let guest = self.compile(wat.as_bytes())?;
                report.cases += 1;

                let state = data();
                let run = catch_unwind(AssertUnwindSafe(|| self.run(&guest, "_start", b"", state)));
                let issue = match run {
                    Err(payload) => Some(HostFuzzIssue::Panic(panic_message(&*payload))),
                    Ok(Err(e)) => return Err(e),
                    Ok(Ok(r)) if r.elapsed > limit + OVERRUN_GRACE => {
                        Some(HostFuzzIssue::Overran {
                            elapsed: r.elapsed,
                            limit,
                        })
                    }
                    Ok(Ok(_)) => None,
                };
                if let Some(issue) = issue {
                    report.findings.push(HostFuzzFinding {
                        module: module.clone(),
                        name: name.clone(),
                        calls: labels,
                        issue,
                    });
                    break;
                }
            }
        }
        Ok(report)
    }

    /// Parameter kinds and result type names of a registered host function;
    /// `None` when a parameter is a reference type.
    fn signature(&self, module: &str, name: &str, data: T) -> Result<Option<Signature>, Error> {
        let out = MemoryOutputPipe::new(0);
        let wasi = self.wasi_ctx(b"", &out, &out)?;
        let mut store = Store::new(&self.engine, self.state(wasi, data));
        let Ok(Extern::Func(f)) = self.linker.get(&mut store, module, name) else {
            return Err(Error::Setup(format!(
                "host function {module}::{name} not found"
            )));
        };
        let ty = f.ty(&store);
        let params: Option<Vec<Param>> = ty.params().map(|t| Param::of(&t)).collect();
        let results = ty.results().map(|t| t.to_string()).collect();
        Ok(params.map(|p| (p, results)))
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}
