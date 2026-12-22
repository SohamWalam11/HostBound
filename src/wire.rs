//! The byte format between [`Sandbox::run_isolated`](crate::Sandbox::run_isolated)
//! and its worker process: a policy, module and input one way, a report the
//! other.
//!
//! Every `Policy` field is destructured without `..`, so adding a field and
//! forgetting it here is a compile error: a worker must never run under a
//! weaker policy than the parent was given.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use crate::error::ViolationKind;
use crate::policy::{Compiler, CpuLimit, Policy, Preopen, WasiPolicy};

/// Largest single field the reader accepts, so a corrupt length cannot make
/// it allocate without bound.
const MAX_FIELD: u64 = 1 << 32;

#[derive(Default)]
pub(crate) struct Writer(pub(crate) Vec<u8>);

impl Writer {
    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub(crate) fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(u8::from(v))
    }
    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub(crate) fn i32(&mut self, v: i32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub(crate) fn usize(&mut self, v: usize) -> &mut Self {
        self.u64(v as u64)
    }
    pub(crate) fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u64(v.len() as u64);
        self.0.extend_from_slice(v);
        self
    }
    pub(crate) fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }
    fn opt_u64(&mut self, v: Option<u64>) -> &mut Self {
        match v {
            Some(x) => self.bool(true).u64(x),
            None => self.bool(false),
        }
    }
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        if self.0.len() < n {
            return Err("truncated message".into());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn bool(&mut self) -> Result<bool, String> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(format!("bad bool {b}")),
        }
    }
    pub(crate) fn u64(&mut self) -> Result<u64, String> {
        let mut b = [0; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }
    pub(crate) fn i32(&mut self) -> Result<i32, String> {
        let mut b = [0; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(i32::from_le_bytes(b))
    }
    pub(crate) fn usize(&mut self) -> Result<usize, String> {
        usize::try_from(self.u64()?).map_err(|e| e.to_string())
    }
    pub(crate) fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let n = self.u64()?;
        if n > MAX_FIELD {
            return Err("field too large".into());
        }
        Ok(self
            .take(usize::try_from(n).map_err(|e| e.to_string())?)?
            .to_vec())
    }
    pub(crate) fn str(&mut self) -> Result<String, String> {
        String::from_utf8(self.bytes()?).map_err(|e| e.to_string())
    }
    fn opt_u64(&mut self) -> Result<Option<u64>, String> {
        Ok(if self.bool()? {
            Some(self.u64()?)
        } else {
            None
        })
    }
    pub(crate) fn end(&self) -> Result<(), String> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("trailing bytes".into())
        }
    }
}

pub(crate) fn write_policy(w: &mut Writer, p: &Policy) -> Result<(), String> {
    let Policy {
        fuel,
        timeout_ms,
        memory_budget_bytes,
        max_table_elements,
        max_instances,
        max_tables,
        max_memories,
        max_wasm_stack_bytes,
        max_module_bytes,
        max_hostcall_bytes,
        stdout_limit_bytes,
        stderr_limit_bytes,
        allowed_host_imports,
        wasi,
        deterministic_seed,
        clock_resolution_ns,
        compile_cache,
        cpu_limit,
        compiler,
        instance_pool,
        host_call_fuel,
    } = p;
    w.u64(*fuel)
        .u64(*timeout_ms)
        .u64(*memory_budget_bytes)
        .u64(*max_table_elements)
        .usize(*max_instances)
        .usize(*max_tables)
        .usize(*max_memories)
        .usize(*max_wasm_stack_bytes)
        .usize(*max_module_bytes)
        .usize(*max_hostcall_bytes)
        .usize(*stdout_limit_bytes)
        .usize(*stderr_limit_bytes)
        .usize(allowed_host_imports.len());
    for (m, n) in allowed_host_imports {
        w.str(m).str(n);
    }
    w.opt_u64(*deterministic_seed)
        .opt_u64(*clock_resolution_ns)
        .bool(*compile_cache)
        .bool(*cpu_limit == CpuLimit::Epoch)
        .bool(*compiler == Compiler::Winch)
        .u64(u64::from(*instance_pool))
        .u64(*host_call_fuel);
    let Some(wasi) = wasi else {
        w.bool(false);
        return Ok(());
    };
    let WasiPolicy {
        args,
        env,
        preopens,
        denied_functions,
        max_resources,
        max_random_bytes,
        max_io_bytes,
        max_bytes_written,
        max_files_created,
        network,
        allow_name_lookup,
    } = wasi;
    w.bool(true).usize(args.len());
    for a in args {
        w.str(a);
    }
    w.usize(env.len());
    for (k, v) in env {
        w.str(k).str(v);
    }
    w.usize(preopens.len());
    for Preopen {
        host_path,
        guest_path,
        read_only,
    } in preopens
    {
        let host = host_path
            .to_str()
            .ok_or_else(|| format!("preopen {} is not UTF-8", host_path.display()))?;
        w.str(host).str(guest_path).bool(*read_only);
    }
    w.usize(denied_functions.len());
    for f in denied_functions {
        w.str(f);
    }
    w.usize(*max_resources)
        .u64(*max_random_bytes)
        .usize(*max_io_bytes)
        .u64(*max_bytes_written)
        .u64(*max_files_created)
        .usize(network.len());
    for g in network {
        w.str(g);
    }
    w.bool(*allow_name_lookup);
    Ok(())
}

pub(crate) fn read_policy(r: &mut Reader<'_>) -> Result<Policy, String> {
    let fuel = r.u64()?;
    let timeout_ms = r.u64()?;
    let memory_budget_bytes = r.u64()?;
    let max_table_elements = r.u64()?;
    let max_instances = r.usize()?;
    let max_tables = r.usize()?;
    let max_memories = r.usize()?;
    let max_wasm_stack_bytes = r.usize()?;
    let max_module_bytes = r.usize()?;
    let max_hostcall_bytes = r.usize()?;
    let stdout_limit_bytes = r.usize()?;
    let stderr_limit_bytes = r.usize()?;
    let mut allowed_host_imports = BTreeSet::new();
    for _ in 0..r.usize()? {
        allowed_host_imports.insert((r.str()?, r.str()?));
    }
    let deterministic_seed = r.opt_u64()?;
    let clock_resolution_ns = r.opt_u64()?;
    let compile_cache = r.bool()?;
    let cpu_limit = if r.bool()? {
        CpuLimit::Epoch
    } else {
        CpuLimit::Fuel
    };
    let compiler = if r.bool()? {
        Compiler::Winch
    } else {
        Compiler::Cranelift
    };
    let instance_pool = u32::try_from(r.u64()?).map_err(|e| e.to_string())?;
    let host_call_fuel = r.u64()?;
    let wasi = if r.bool()? {
        let args = (0..r.usize()?).map(|_| r.str()).collect::<Result<_, _>>()?;
        let env = (0..r.usize()?)
            .map(|_| Ok((r.str()?, r.str()?)))
            .collect::<Result<_, String>>()?;
        let preopens = (0..r.usize()?)
            .map(|_| {
                Ok(Preopen {
                    host_path: PathBuf::from(r.str()?),
                    guest_path: r.str()?,
                    read_only: r.bool()?,
                })
            })
            .collect::<Result<_, String>>()?;
        let denied_functions = (0..r.usize()?).map(|_| r.str()).collect::<Result<_, _>>()?;
        let max_resources = r.usize()?;
        let max_random_bytes = r.u64()?;
        let max_io_bytes = r.usize()?;
        let max_bytes_written = r.u64()?;
        let max_files_created = r.u64()?;
        let network = (0..r.usize()?).map(|_| r.str()).collect::<Result<_, _>>()?;
        let allow_name_lookup = r.bool()?;
        Some(WasiPolicy {
            args,
            env,
            preopens,
            denied_functions,
            max_resources,
            max_random_bytes,
            max_io_bytes,
            max_bytes_written,
            max_files_created,
            network,
            allow_name_lookup,
        })
    } else {
        None
    };
    Ok(Policy {
        fuel,
        timeout_ms,
        memory_budget_bytes,
        max_table_elements,
        max_instances,
        max_tables,
        max_memories,
        max_wasm_stack_bytes,
        max_module_bytes,
        max_hostcall_bytes,
        stdout_limit_bytes,
        stderr_limit_bytes,
        allowed_host_imports,
        wasi,
        deterministic_seed,
        clock_resolution_ns,
        compile_cache,
        cpu_limit,
        compiler,
        instance_pool,
        host_call_fuel,
    })
}

const KINDS: [ViolationKind; 11] = [
    ViolationKind::ImportDenied,
    ViolationKind::ModuleTooLarge,
    ViolationKind::CompileTimeout,
    ViolationKind::FuelExhausted,
    ViolationKind::Timeout,
    ViolationKind::MemoryBudget,
    ViolationKind::TableLimit,
    ViolationKind::StackOverflow,
    ViolationKind::ResourceLimit,
    ViolationKind::HostcallTooLarge,
    ViolationKind::SharedBudget,
];

pub(crate) fn kind_to_u8(k: ViolationKind) -> u8 {
    KINDS
        .iter()
        .position(|x| *x == k)
        .map_or(u8::MAX, |i| i as u8)
}

pub(crate) fn kind_from_u8(b: u8) -> Result<ViolationKind, String> {
    KINDS
        .get(usize::from(b))
        .copied()
        .ok_or_else(|| format!("unknown violation kind {b}"))
}

pub(crate) fn duration(r: &mut Reader<'_>) -> Result<Duration, String> {
    Ok(Duration::from_nanos(r.u64()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies_round_trip() {
        let mut p = Policy::default();
        p.allow_host_import("host", "log");
        p.deterministic_seed = Some(9);
        p.clock_resolution_ns = None;
        p.cpu_limit = CpuLimit::Epoch;
        p.compiler = Compiler::Winch;
        p.instance_pool = 3;
        p.host_call_fuel = 7;
        let w = p.enable_wasi();
        w.args = vec!["a".into(), "b c".into()];
        w.env = vec![("K".into(), "V".into())];
        w.preopens.push(Preopen {
            host_path: "data".into(),
            guest_path: "/data".into(),
            read_only: true,
        });
        w.denied_functions.insert("fd_write".into());
        w.network = vec!["tcp:127.0.0.1:80".into()];
        let mut out = Writer::default();
        write_policy(&mut out, &p).unwrap();
        let mut r = Reader(&out.0);
        assert_eq!(read_policy(&mut r).unwrap(), p);
        r.end().unwrap();
        let mut out = Writer::default();
        write_policy(&mut out, &Policy::strict()).unwrap();
        assert_eq!(read_policy(&mut Reader(&out.0)).unwrap(), Policy::strict());
    }

    #[test]
    fn every_kind_round_trips_and_corrupt_input_is_refused() {
        for k in KINDS {
            assert_eq!(kind_from_u8(kind_to_u8(k)).unwrap(), k);
        }
        assert!(kind_from_u8(200).is_err());
        assert!(Reader(&[1, 2]).u64().is_err());
        let mut huge = Writer::default();
        huge.u64(u64::MAX);
        assert!(Reader(&huge.0).bytes().is_err());
    }
}
