//! What a guest asks the host for, read from its imports without compiling
//! it, and the smallest policy that grants exactly that.
//!
//! ```
//! # fn main() -> Result<(), hostbound::Error> {
//! let wasm = wat::parse_str(r#"(module
//!     (import "wasi_snapshot_preview1" "fd_write"
//!         (func (param i32 i32 i32 i32) (result i32)))
//!     (memory (export "memory") 1)
//!     (func (export "_start")))"#).unwrap();
//! let caps = hostbound::infer::capabilities(&wasm)?;
//! assert!(caps.classes().contains(&hostbound::infer::Capability::Stdio));
//! let policy = caps.policy();
//! assert!(policy.wasi.is_some());
//! # Ok(()) }
//! ```
//!
//! [`diff`] compares two versions of a guest, so a plugin update that starts
//! asking for the filesystem or the network can be caught before it ships.

use std::collections::BTreeSet;
use std::fmt;

use wasmparser::{Parser, Payload, TypeRef};

use crate::{Error, Policy, WASM_PAGE};

/// A kind of host access, ordered roughly from harmless to sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Capability {
    /// Standard input, output and error, and WASI streams.
    Stdio,
    /// Program arguments.
    Args,
    /// Environment variables.
    Env,
    /// Wall and monotonic clocks.
    Clock,
    /// Random bytes.
    Random,
    /// Waiting on timers or I/O (`poll_oneoff`, `wasi:io/poll`).
    Poll,
    /// Process exit and other harmless WASI calls.
    Process,
    /// Files and directories. Needs at least one preopen to do anything.
    Filesystem,
    /// Sockets. Needs network grants to do anything.
    Network,
    /// Resolving host names.
    NameLookup,
    /// A host function outside WASI, which the embedder must provide.
    HostFunction,
    /// Something `hostbound` never grants, such as an imported memory or a
    /// WASI module other than `wasi_snapshot_preview1`. The guest cannot run.
    Unsupported,
}

impl Capability {
    /// Short lowercase name, as printed by `hostbound infer`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Args => "args",
            Self::Env => "env",
            Self::Clock => "clock",
            Self::Random => "random",
            Self::Poll => "poll",
            Self::Process => "process",
            Self::Filesystem => "filesystem",
            Self::Network => "network",
            Self::NameLookup => "name-lookup",
            Self::HostFunction => "host-function",
            Self::Unsupported => "unsupported",
        }
    }

    /// Whether gaining this capability should get a person's attention.
    pub fn is_sensitive(self) -> bool {
        matches!(
            self,
            Self::Env
                | Self::Filesystem
                | Self::Network
                | Self::NameLookup
                | Self::HostFunction
                | Self::Unsupported
        )
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One import and the capability it implies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Requirement {
    /// What the import gives access to.
    pub capability: Capability,
    /// `module::name` for a core module, the interface name for a component.
    pub import: String,
}

/// Everything a guest imports, classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// `true` for a WASI 0.2 component, `false` for a core module.
    pub component: bool,
    /// Every import, sorted by capability then name.
    pub requirements: BTreeSet<Requirement>,
    /// Non-WASI function imports of a core module, as `(module, name)`.
    pub host_imports: BTreeSet<(String, String)>,
    /// Sum of the initial sizes of the memories a core module defines.
    pub initial_memory_bytes: u64,
    /// Size of the module in bytes.
    pub module_bytes: usize,
    /// Features of a core module that let memory bugs *inside* the guest
    /// change what it does. The sandbox still holds; the guest's results do
    /// not.
    pub integrity: Integrity,
}

/// What lets a memory bug inside a guest change its behaviour or its output.
///
/// WebAssembly keeps a guest from reaching the host, not from corrupting
/// itself: linear memory has no guard pages between objects, no stack
/// canaries and no ASLR, so a C or C++ buffer overflow compiled to Wasm still
/// works inside the module (Lehmann, Kinder and Pradel, *Everything Old is
/// New Again: Binary Security of WebAssembly*, USENIX Security 2020).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Integrity {
    /// The code makes indirect calls (`call_indirect`, `call_ref`). Wasm checks
    /// only the function type, so a corrupted index can call any function of
    /// that type.
    pub indirect_calls: bool,
    /// The module exports a memory: the host reads results from memory the
    /// guest's own bugs can overwrite.
    pub exports_memory: bool,
    /// The module names a `__stack_pointer` global: compilers such as LLVM keep
    /// part of the call stack (arrays, address-taken locals) in linear memory,
    /// where an overflow reaches neighbouring locals.
    pub linear_memory_stack: bool,
}

/// Reads the imports of a core module or component.
///
/// Nothing is compiled or run. The bytes are parsed, not validated, so a
/// module accepted here can still be rejected by [`Sandbox::compile`].
///
/// [`Sandbox::compile`]: crate::Sandbox::compile
pub fn capabilities(bytes: &[u8]) -> Result<Capabilities, Error> {
    let bad = |e: wasmparser::BinaryReaderError| Error::InvalidModule(e.to_string());
    let mut caps = Capabilities {
        component: false,
        requirements: BTreeSet::new(),
        host_imports: BTreeSet::new(),
        initial_memory_bytes: 0,
        module_bytes: bytes.len(),
        integrity: Integrity::default(),
    };
    // Nested modules and components (a component's own core modules) are
    // implementation details: only the outermost imports reach the host.
    let mut depth = 0usize;
    for payload in Parser::new(0).parse_all(bytes) {
        match payload.map_err(bad)? {
            Payload::Version { encoding, .. } if depth == 0 => {
                caps.component = matches!(encoding, wasmparser::Encoding::Component);
            }
            Payload::ModuleSection { .. } | Payload::ComponentSection { .. } => depth += 1,
            Payload::End(_) => depth = depth.saturating_sub(1),
            Payload::ImportSection(s) if depth == 0 => {
                for import in s.into_imports() {
                    let import = import.map_err(bad)?;
                    caps.add_core_import(import.module, import.name, import.ty);
                }
            }
            Payload::MemorySection(s) if depth == 0 => {
                for m in s {
                    let pages = m.map_err(bad)?.initial;
                    caps.initial_memory_bytes = caps
                        .initial_memory_bytes
                        .saturating_add(pages.saturating_mul(WASM_PAGE));
                }
            }
            Payload::ExportSection(s) if depth == 0 => {
                for e in s {
                    if e.map_err(bad)?.kind == wasmparser::ExternalKind::Memory {
                        caps.integrity.exports_memory = true;
                    }
                }
            }
            Payload::CodeSectionEntry(body) if depth == 0 && !caps.integrity.indirect_calls => {
                let mut ops = body.get_operators_reader().map_err(bad)?;
                while !ops.eof() {
                    use wasmparser::Operator as Op;
                    if matches!(
                        ops.read().map_err(bad)?,
                        Op::CallIndirect { .. }
                            | Op::ReturnCallIndirect { .. }
                            | Op::CallRef { .. }
                            | Op::ReturnCallRef { .. }
                    ) {
                        caps.integrity.indirect_calls = true;
                        break;
                    }
                }
            }
            Payload::CustomSection(c) if depth == 0 => {
                if let wasmparser::KnownCustom::Name(names) = c.as_known() {
                    for n in names {
                        if let Ok(wasmparser::Name::Global(map)) = n {
                            caps.integrity.linear_memory_stack |= map
                                .into_iter()
                                .flatten()
                                .any(|naming| naming.name == "__stack_pointer");
                        }
                    }
                }
            }
            Payload::ComponentImportSection(s) if depth == 0 => {
                for import in s {
                    let name = import.map_err(bad)?.name.name;
                    caps.requirements.insert(Requirement {
                        capability: classify_interface(name),
                        import: name.to_owned(),
                    });
                }
            }
            _ => {}
        }
    }
    Ok(caps)
}

impl Capabilities {
    fn add_core_import(&mut self, module: &str, name: &str, ty: TypeRef) {
        let capability = match ty {
            TypeRef::Func(_) if module == "wasi_snapshot_preview1" => classify_p1(name),
            TypeRef::Func(_) if module == "wasi_unstable" => Capability::Unsupported,
            TypeRef::Func(_) => {
                self.host_imports
                    .insert((module.to_owned(), name.to_owned()));
                Capability::HostFunction
            }
            _ => Capability::Unsupported,
        };
        self.requirements.insert(Requirement {
            capability,
            import: format!("{module}::{name}"),
        });
    }

    /// The distinct capabilities, without the imports behind them.
    pub fn classes(&self) -> BTreeSet<Capability> {
        self.requirements.iter().map(|r| r.capability).collect()
    }

    /// Whether the guest needs WASI at all.
    pub fn needs_wasi(&self) -> bool {
        self.component
            || self
                .requirements
                .iter()
                .any(|r| r.import.starts_with("wasi"))
    }

    /// The smallest policy that admits this guest.
    ///
    /// Starts from [`Policy::default`] (the strict profile) and adds only
    /// what the imports require:
    /// - WASI, if any WASI function or interface is imported;
    /// - each non-WASI function import in `allowed_host_imports`;
    /// - a memory budget and module size limit large enough for the guest.
    ///
    /// Some grants need facts the module does not contain, so they are left
    /// out and listed by [`Capabilities::notes`] instead: which directories
    /// to preopen, which addresses to allow, and the host functions
    /// themselves.
    pub fn policy(&self) -> Policy {
        let mut p = Policy::default();
        if self.needs_wasi() {
            p.enable_wasi();
        }
        p.allowed_host_imports = self.host_imports.clone();
        // Room for the initial memory plus the same headroom the default
        // budget gives a small guest.
        let need = self.initial_memory_bytes.saturating_add(16 * 1024 * 1024);
        p.memory_budget_bytes = p.memory_budget_bytes.max(need);
        p.max_module_bytes = p.max_module_bytes.max(self.module_bytes);
        p
    }

    /// What [`Capabilities::policy`] could not decide on its own.
    pub fn notes(&self) -> Vec<String> {
        let classes = self.classes();
        let mut notes = Vec::new();
        if classes.contains(&Capability::Filesystem) {
            notes.push(
                "uses the filesystem: add a [[wasi.preopens]] entry for each directory it may use"
                    .to_owned(),
            );
        }
        if classes.contains(&Capability::Network) {
            notes.push(if self.component {
                "uses sockets: list allowed destinations in wasi.network".to_owned()
            } else {
                "imports socket functions: WASI preview 1 modules cannot open sockets in hostbound"
                    .to_owned()
            });
        }
        if classes.contains(&Capability::NameLookup) {
            notes.push(
                "resolves host names: set wasi.allow_name_lookup = true if it should".to_owned(),
            );
        }
        if classes.contains(&Capability::Env) {
            notes
                .push("reads environment variables: add only the ones it needs to wasi.env".into());
        }
        if !self.host_imports.is_empty() {
            notes.push(
                "imports host functions: the embedder must register each one with Sandbox::host_fn"
                    .to_owned(),
            );
        }
        for r in &self.requirements {
            if r.capability == Capability::Unsupported {
                notes.push(format!("{}: never granted, the guest cannot run", r.import));
            }
        }
        let i = &self.integrity;
        if i.linear_memory_stack {
            notes.push(
                "keeps a call stack in linear memory (__stack_pointer): a buffer overflow in the guest can overwrite its locals, with no canaries or ASLR to stop it; treat its output as untrusted"
                    .to_owned(),
            );
        }
        if i.indirect_calls {
            notes.push(
                "makes indirect calls: memory corruption inside the guest can redirect them to any function of the same type"
                    .to_owned(),
            );
        }
        if i.exports_memory && !i.linear_memory_stack {
            notes.push(
                "exports its memory: results read from it are only as trustworthy as the guest's own memory safety"
                    .to_owned(),
            );
        }
        notes
    }
}

/// The difference in what two versions of a guest import.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapabilityDiff {
    /// Imports only the newer guest has.
    pub added: BTreeSet<Requirement>,
    /// Imports only the older guest has.
    pub removed: BTreeSet<Requirement>,
    /// Capability kinds the newer guest gains, which the older had none of.
    pub new_classes: BTreeSet<Capability>,
}

impl CapabilityDiff {
    /// Whether the newer guest gains a sensitive capability it did not have.
    pub fn escalates(&self) -> bool {
        self.new_classes.iter().any(|c| c.is_sensitive())
    }
}

/// Compares `old` and `new`.
pub fn diff(old: &Capabilities, new: &Capabilities) -> CapabilityDiff {
    let old_classes = old.classes();
    CapabilityDiff {
        added: new
            .requirements
            .difference(&old.requirements)
            .cloned()
            .collect(),
        removed: old
            .requirements
            .difference(&new.requirements)
            .cloned()
            .collect(),
        new_classes: new.classes().difference(&old_classes).copied().collect(),
    }
}

fn classify_p1(name: &str) -> Capability {
    match name {
        "fd_write"
        | "fd_read"
        | "fd_close"
        | "fd_fdstat_get"
        | "fd_seek"
        | "fd_tell"
        | "fd_fdstat_set_flags" => Capability::Stdio,
        "args_get" | "args_sizes_get" => Capability::Args,
        "environ_get" | "environ_sizes_get" => Capability::Env,
        "clock_time_get" | "clock_res_get" => Capability::Clock,
        "random_get" => Capability::Random,
        "poll_oneoff" => Capability::Poll,
        "proc_exit" | "proc_raise" | "sched_yield" => Capability::Process,
        n if n.starts_with("sock_") => Capability::Network,
        n if n.starts_with("path_") || n.starts_with("fd_") => Capability::Filesystem,
        _ => Capability::Unsupported,
    }
}

fn classify_interface(name: &str) -> Capability {
    let iface = name.split('@').next().unwrap_or(name);
    match iface {
        "wasi:sockets/ip-name-lookup" => Capability::NameLookup,
        i if i.starts_with("wasi:sockets/") => Capability::Network,
        i if i.starts_with("wasi:filesystem/") => Capability::Filesystem,
        "wasi:cli/environment" => Capability::Env,
        i if i.starts_with("wasi:clocks/") => Capability::Clock,
        i if i.starts_with("wasi:random/") => Capability::Random,
        "wasi:io/poll" => Capability::Poll,
        i if i.starts_with("wasi:io/") || i.starts_with("wasi:cli/std") => Capability::Stdio,
        i if i.starts_with("wasi:cli/terminal") => Capability::Stdio,
        "wasi:cli/exit" => Capability::Process,
        _ => Capability::HostFunction,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(imports: &str) -> Vec<u8> {
        wat::parse_str(format!(
            "(module {imports} (memory (export \"memory\") 2) (func (export \"_start\")))"
        ))
        .unwrap()
    }

    const FD_WRITE: &str = r#"(import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))"#;
    const PATH_OPEN: &str = r#"(import "wasi_snapshot_preview1" "path_open" (func (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))"#;
    const HOST: &str = r#"(import "env" "log" (func (param i32)))"#;

    #[test]
    fn no_imports_needs_nothing() {
        let caps = capabilities(&module("")).unwrap();
        assert!(caps.requirements.is_empty());
        assert_eq!(caps.initial_memory_bytes, 2 * WASM_PAGE);
        let p = caps.policy();
        assert!(p.wasi.is_none());
        assert!(p.allowed_host_imports.is_empty());
        assert_eq!(p, Policy::default());
    }

    #[test]
    fn classifies_wasi_and_host_imports() {
        let caps = capabilities(&module(&format!("{FD_WRITE}{PATH_OPEN}{HOST}"))).unwrap();
        let classes: Vec<_> = caps.classes().into_iter().collect();
        assert_eq!(
            classes,
            [
                Capability::Stdio,
                Capability::Filesystem,
                Capability::HostFunction
            ]
        );
        let p = caps.policy();
        assert!(p.wasi.is_some());
        assert!(
            p.allowed_host_imports
                .contains(&("env".into(), "log".into()))
        );
        assert!(caps.notes().iter().any(|n| n.contains("preopens")));
    }

    #[test]
    fn inferred_policy_admits_the_module() {
        let wasm = module(FD_WRITE);
        let caps = capabilities(&wasm).unwrap();
        let sandbox: crate::Sandbox = crate::Sandbox::new(caps.policy()).unwrap();
        sandbox.compile(&wasm).unwrap();
        // The strict default would not.
        let strict: crate::Sandbox = crate::Sandbox::new(Policy::default()).unwrap();
        assert!(strict.compile(&wasm).is_err());
    }

    #[test]
    fn diff_flags_new_sensitive_capabilities() {
        let old = capabilities(&module(FD_WRITE)).unwrap();
        let new = capabilities(&module(&format!("{FD_WRITE}{PATH_OPEN}"))).unwrap();
        let d = diff(&old, &new);
        assert_eq!(d.added.len(), 1);
        assert!(d.removed.is_empty());
        assert!(d.escalates());
        assert!(!diff(&new, &old).escalates());
        assert!(!diff(&old, &old).escalates());
    }

    #[test]
    fn imported_memory_is_unsupported() {
        let caps = capabilities(&module(r#"(import "env" "mem" (memory 1))"#)).unwrap();
        assert!(caps.classes().contains(&Capability::Unsupported));
    }

    #[test]
    fn classifies_component_interfaces() {
        assert_eq!(
            classify_interface("wasi:sockets/tcp@0.2.0"),
            Capability::Network
        );
        assert_eq!(
            classify_interface("wasi:sockets/ip-name-lookup@0.2.0"),
            Capability::NameLookup
        );
        assert_eq!(
            classify_interface("wasi:filesystem/preopens@0.2.0"),
            Capability::Filesystem
        );
        assert_eq!(
            classify_interface("wasi:cli/stdout@0.2.0"),
            Capability::Stdio
        );
        assert_eq!(classify_interface("wasi:io/poll@0.2.0"), Capability::Poll);
    }

    #[test]
    fn reports_what_lets_memory_bugs_change_the_guest() {
        let plain =
            capabilities(&wat::parse_str("(module (func (export \"_start\")))").unwrap()).unwrap();
        assert_eq!(plain.integrity, Integrity::default());
        let c_like = wat::parse_str(
            r#"(module
                 (type $t (func))
                 (table 1 funcref)
                 (memory (export "memory") 1)
                 (global $__stack_pointer (mut i32) (i32.const 65536))
                 (func (export "_start") (call_indirect (type $t) (i32.const 0))))"#,
        )
        .unwrap();
        let caps = capabilities(&c_like).unwrap();
        assert!(caps.integrity.indirect_calls && caps.integrity.exports_memory);
        assert!(caps.integrity.linear_memory_stack, "{:?}", caps.integrity);
        let notes = caps.notes().join(
            "
",
        );
        assert!(
            notes.contains("__stack_pointer") && notes.contains("indirect calls"),
            "{notes}"
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(
            capabilities(b"not wasm"),
            Err(Error::InvalidModule(_))
        ));
    }
}
