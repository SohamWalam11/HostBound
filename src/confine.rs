//! OS confinement for [`Sandbox::run_isolated`](crate::Sandbox::run_isolated)
//! workers: a second wall that still stands if Wasmtime itself has a bug.
//!
//! - **Linux**, applied by the worker to itself before it reads the module:
//!   - Landlock: the filesystem is reduced to the policy's preopens
//!     (read-only ones stay read-only). Best effort: kernels without Landlock
//!     (before 5.13) run without it, and the report says so.
//!   - seccomp: new processes (`execve`, `fork`, `clone` without
//!     `CLONE_THREAD`), `ptrace`, cross-process memory access, kernel
//!     modules, mounts, namespaces, BPF, `io_uring` and, without network
//!     grants, `socket` are refused with `EPERM`. It is a deny list: what is
//!     not listed stays allowed, so ordinary threads, memory and file I/O
//!     inside the preopens keep working.
//! - **Windows**, applied by the parent: the worker runs in a Job Object that
//!   caps its committed memory, forbids child processes, and is killed when
//!   the parent drops the job.
//! - **macOS and others**: nothing beyond the process boundary.

use crate::policy::Policy;

/// Confines the current process (a worker) and returns what was applied.
#[cfg(target_os = "linux")]
pub(crate) fn confine_self(policy: &Policy) -> Vec<String> {
    let mut applied = Vec::new();
    match landlock(policy) {
        Ok(Some(s)) => applied.push(s),
        Ok(None) => {}
        Err(e) => applied.push(format!("landlock failed: {e}")),
    }
    match seccomp(policy) {
        Ok(Some(s)) => applied.push(s),
        Ok(None) => {}
        Err(e) => applied.push(format!("seccomp failed: {e}")),
    }
    applied
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn confine_self(_policy: &Policy) -> Vec<String> {
    Vec::new()
}

#[cfg(target_os = "linux")]
fn landlock(policy: &Policy) -> Result<Option<String>, String> {
    use landlock::{
        ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
        path_beneath_rules,
    };
    let abi = ABI::V3;
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .and_then(Ruleset::create)
        .map_err(|e| e.to_string())?;
    for p in policy.wasi.iter().flat_map(|w| &w.preopens) {
        let access = if p.read_only {
            AccessFs::from_read(abi)
        } else {
            AccessFs::from_all(abi)
        };
        ruleset = ruleset
            .add_rules(path_beneath_rules([&p.host_path], access))
            .map_err(|e| e.to_string())?;
    }
    let status = ruleset.restrict_self().map_err(|e| e.to_string())?;
    Ok(match status.ruleset {
        RulesetStatus::FullyEnforced => Some("landlock".into()),
        RulesetStatus::PartiallyEnforced => Some("landlock (partial: older kernel)".into()),
        RulesetStatus::NotEnforced => None,
    })
}

#[cfg(target_os = "linux")]
fn seccomp(policy: &Policy) -> Result<Option<String>, String> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule,
    };
    use std::collections::BTreeMap;

    let Some(arch) = arch() else {
        return Ok(None);
    };

    let mut denied: Vec<i64> = vec![
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_kcmp,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_reboot,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_open_by_handle_at,
        libc::SYS_io_uring_setup,
        libc::SYS_swapon,
        libc::SYS_swapoff,
    ];
    #[cfg(target_arch = "x86_64")]
    denied.extend([libc::SYS_fork, libc::SYS_vfork]);
    let network = policy.wasi.as_ref().is_some_and(|w| !w.network.is_empty());
    if !network {
        denied.push(libc::SYS_socket);
        denied.push(libc::SYS_socketpair);
    }

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
        denied.into_iter().map(|s| (s, Vec::new())).collect();
    // `clone` without CLONE_THREAD makes a process; threads stay allowed.
    let new_process = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
        0,
    )
    .and_then(|c| SeccompRule::new(vec![c]))
    .map_err(|e| e.to_string())?;
    rules.insert(libc::SYS_clone, vec![new_process]);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(|e| e.to_string())?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| e.to_string())?;

    // `clone3` passes its flags in a struct seccomp cannot read. Refusing it
    // with ENOSYS makes libc fall back to `clone`, which the rule above checks.
    let clone3 = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(|e| e.to_string())?;
    let clone3: BpfProgram = clone3
        .try_into()
        .map_err(|e: seccompiler::BackendError| e.to_string())?;

    seccompiler::apply_filter_all_threads(&clone3).map_err(|e| e.to_string())?;
    seccompiler::apply_filter_all_threads(&program).map_err(|e| e.to_string())?;
    Ok(Some("seccomp".into()))
}

#[cfg(target_os = "linux")]
fn arch() -> Option<seccompiler::TargetArch> {
    use seccompiler::TargetArch;
    if cfg!(target_arch = "x86_64") {
        Some(TargetArch::x86_64)
    } else if cfg!(target_arch = "aarch64") {
        Some(TargetArch::aarch64)
    } else if cfg!(target_arch = "riscv64") {
        Some(TargetArch::riscv64)
    } else {
        None
    }
}

/// A Job Object holding one worker. Dropping it kills the worker.
#[cfg(windows)]
pub(crate) struct Job(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
// SAFETY (whole impl): plain Win32 calls. Every pointer passed is either a
// local we own for the duration of the call (`info`) or null; handles come
// from `CreateJobObjectW` (checked for null) and from a live `Child`, and the
// job handle is closed exactly once, in `Drop`.
#[allow(unsafe_code)]
impl Job {
    /// Puts `child` in a new job: at most one process (no children), at most
    /// `memory_limit` bytes committed, killed on job close, no error dialogs.
    pub(crate) fn confine(
        child: &std::process::Child,
        memory_limit: usize,
    ) -> Result<Self, String> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        };
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(format!(
                "CreateJobObjectW: {}",
                std::io::Error::last_os_error()
            ));
        }
        let job = Self(handle);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        info.BasicLimitInformation.ActiveProcessLimit = 1;
        info.ProcessMemoryLimit = memory_limit;
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(format!(
                "SetInformationJobObject: {}",
                std::io::Error::last_os_error()
            ));
        }
        let ok = unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) };
        if ok == 0 {
            return Err(format!(
                "AssignProcessToJobObject: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(job)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateJobObjectW and is closed only here.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

/// What confinement does, not only that it was applied: a confined process
/// cannot start another program and cannot read outside its preopens. The
/// check runs in a child (this test binary, re-run), because confinement
/// cannot be undone.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use crate::policy::{Policy, Preopen};

    const CHILD: &str = "HOSTBOUND_CONFINE_CHILD";
    const NAME: &str = "confine::tests::a_confined_process_cannot_spawn_or_read_outside";

    #[test]
    fn a_confined_process_cannot_spawn_or_read_outside() {
        if let Some(dir) = std::env::var_os(CHILD) {
            let dir = std::path::PathBuf::from(dir);
            let mut policy = Policy::default();
            policy.enable_wasi().preopens = vec![Preopen {
                host_path: dir.clone(),
                guest_path: "/".into(),
                read_only: false,
            }];
            let applied = super::confine_self(&policy);
            println!("applied: {applied:?}");
            assert!(applied.iter().any(|a| a == "seccomp"), "{applied:?}");
            assert!(
                std::process::Command::new("/bin/true").status().is_err(),
                "a confined process started another program"
            );
            if applied.iter().any(|a| a.starts_with("landlock")) {
                assert!(
                    std::fs::read("/etc/passwd").is_err(),
                    "read outside the preopen"
                );
                std::fs::write(dir.join("inside"), b"x").expect("write inside the preopen");
            }
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, dir.path())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{text}");
        assert!(text.contains("1 passed"), "{text}");
    }
}
