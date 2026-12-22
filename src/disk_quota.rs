//! Disk quotas for WASI preview 1 guests ([`WasiPolicy::max_bytes_written`],
//! [`WasiPolicy::max_files_created`]).
//!
//! A timeout bounds how long a guest runs, not what it leaves behind: within
//! five seconds a guest can write a gigabyte to a writable preopen or create
//! thousands of files (the `disk-fill` and `inode-flood` guests, after Yu et
//! al., USENIX Security 2025). The damage outlives the run and is charged to
//! no memory limit.
//!
//! This shadows the preview 1 functions that grow a file system with
//! wrappers that check a per-run quota and then call Wasmtime's own
//! implementation:
//! - `fd_write`, `fd_pwrite` to regular files, and `fd_filestat_set_size`
//!   growing a file, count bytes;
//! - `path_open` with `O_CREAT` of a file that does not exist yet,
//!   `path_create_directory`, `path_symlink` and `path_link` count files.
//!
//! A call that would go over the quota does nothing and returns `EDQUOT`
//! ("disk quota exceeded"), so the guest can handle it as it would on a full
//! disk. Bytes are counted as written, not as the net size on disk: a guest
//! that rewrites one block a million times uses a million blocks of quota.
//! Writes to stdout and stderr are capped separately and not counted here.
//!
//! Whether a descriptor is a regular file is asked of Wasmtime once and
//! remembered, because asking costs a blocking-thread hop and a system call
//! per write. Every call that can change what a descriptor number refers to
//! (`path_open`, `fd_close`, `fd_renumber`, `sock_accept`) is wrapped too and
//! forgets all of it first.
//!
//! [`WasiPolicy::max_bytes_written`]: crate::WasiPolicy::max_bytes_written
//! [`WasiPolicy::max_files_created`]: crate::WasiPolicy::max_files_created

use std::collections::BTreeMap;
use wasmtime::{AsContextMut as _, Caller, Extern, Linker};
use wasmtime_wasi::p1::types::{Errno, Fd, Filetype, Lookupflags};
use wasmtime_wasi::p1::wasi_snapshot_preview1::{self as p1, WasiSnapshotPreview1 as _};

use wiggle::{GuestMemory, GuestPtr};

use crate::sandbox::SandboxState;

/// What one run may still write.
#[derive(Debug)]
pub(crate) struct DiskQuota {
    bytes_left: u64,
    files_left: u64,
    /// Descriptor number to whether it is a regular file, as last asked.
    kinds: BTreeMap<i32, bool>,
}

impl DiskQuota {
    pub(crate) fn new(max_bytes: u64, max_files: u64) -> Self {
        Self {
            bytes_left: max_bytes,
            files_left: max_files,
            kinds: BTreeMap::new(),
        }
    }
}

const EDQUOT: i32 = Errno::Dquot as i32;

/// Replaces the preview 1 functions that grow a file system. Call after
/// `p1::add_to_linker_async`.
pub(crate) fn shadow_p1<T: Send + 'static>(
    linker: &mut Linker<SandboxState<T>>,
) -> wasmtime::Result<()> {
    linker.allow_shadowing(true);
    let m = "wasi_snapshot_preview1";

    linker.func_wrap_async(
        m,
        "fd_write",
        |mut c: Caller<'_, SandboxState<T>>, (fd, iovs, n, out): (i32, i32, i32, i32)| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                let need = iovec_bytes(mem, iovs, n);
                let mut gm = GuestMemory::Unshared(mem);
                let file = is_file(s, &mut gm, fd).await;
                if file && need > s.disk.bytes_left {
                    return Ok(EDQUOT);
                }
                let errno = p1::fd_write(&mut s.wasi, &mut gm, fd, iovs, n, out).await?;
                if file && errno == 0 {
                    s.disk.bytes_left = s.disk.bytes_left.saturating_sub(written(&gm, out));
                }
                Ok(errno)
            })
        },
    )?;

    linker.func_wrap_async(
        m,
        "fd_pwrite",
        |mut c: Caller<'_, SandboxState<T>>,
         (fd, iovs, n, offset, out): (i32, i32, i32, i64, i32)| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                let need = iovec_bytes(mem, iovs, n);
                let mut gm = GuestMemory::Unshared(mem);
                let file = is_file(s, &mut gm, fd).await;
                if file && need > s.disk.bytes_left {
                    return Ok(EDQUOT);
                }
                let errno = p1::fd_pwrite(&mut s.wasi, &mut gm, fd, iovs, n, offset, out).await?;
                if file && errno == 0 {
                    s.disk.bytes_left = s.disk.bytes_left.saturating_sub(written(&gm, out));
                }
                Ok(errno)
            })
        },
    )?;

    linker.func_wrap_async(
        m,
        "fd_filestat_set_size",
        |mut c: Caller<'_, SandboxState<T>>, (fd, size): (i32, i64)| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                let mut gm = GuestMemory::Unshared(mem);
                let current = s
                    .wasi
                    .fd_filestat_get(&mut gm, Fd::from(fd as u32))
                    .await
                    .map(|st| st.size)
                    .unwrap_or(0);
                let growth = (size as u64).saturating_sub(current);
                if growth > s.disk.bytes_left {
                    return Ok(EDQUOT);
                }
                let errno = p1::fd_filestat_set_size(&mut s.wasi, &mut gm, fd, size).await?;
                if errno == 0 {
                    s.disk.bytes_left -= growth;
                }
                Ok(errno)
            })
        },
    )?;

    linker.func_wrap_async(
        m,
        "path_open",
        |mut c: Caller<'_, SandboxState<T>>,
         (dir, flags, path, len, oflags, base, inherit, fdflags, out): (
            i32,
            i32,
            i32,
            i32,
            i32,
            i64,
            i64,
            i32,
            i32,
        )| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                let mut gm = GuestMemory::Unshared(mem);
                // O_CREAT of a name that does not exist yet makes a new file.
                let creates = oflags & 1 != 0 && !exists(s, &mut gm, dir, path, len).await;
                if creates && s.disk.files_left == 0 {
                    return Ok(EDQUOT);
                }
                s.disk.kinds.clear();
                let errno = p1::path_open(
                    &mut s.wasi,
                    &mut gm,
                    dir,
                    flags,
                    path,
                    len,
                    oflags,
                    base,
                    inherit,
                    fdflags,
                    out,
                )
                .await?;
                if creates && errno == 0 {
                    s.disk.files_left -= 1;
                }
                Ok(errno)
            })
        },
    )?;

    linker.func_wrap_async(
        m,
        "path_create_directory",
        |mut c: Caller<'_, SandboxState<T>>, (dir, path, len): (i32, i32, i32)| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                let mut gm = GuestMemory::Unshared(mem);
                if s.disk.files_left == 0 {
                    return Ok(EDQUOT);
                }
                let errno = p1::path_create_directory(&mut s.wasi, &mut gm, dir, path, len).await?;
                if errno == 0 {
                    s.disk.files_left -= 1;
                }
                Ok(errno)
            })
        },
    )?;

    linker.func_wrap_async(
        m,
        "path_symlink",
        |mut c: Caller<'_, SandboxState<T>>,
         (old, old_len, dir, new, new_len): (i32, i32, i32, i32, i32)| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                let mut gm = GuestMemory::Unshared(mem);
                if s.disk.files_left == 0 {
                    return Ok(EDQUOT);
                }
                let errno =
                    p1::path_symlink(&mut s.wasi, &mut gm, old, old_len, dir, new, new_len).await?;
                if errno == 0 {
                    s.disk.files_left -= 1;
                }
                Ok(errno)
            })
        },
    )?;

    linker.func_wrap_async(
        m,
        "path_link",
        |mut c: Caller<'_, SandboxState<T>>,
         (old_dir, old_flags, old, old_len, new_dir, new, new_len): (
            i32,
            i32,
            i32,
            i32,
            i32,
            i32,
            i32,
        )| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                let mut gm = GuestMemory::Unshared(mem);
                if s.disk.files_left == 0 {
                    return Ok(EDQUOT);
                }
                let errno = p1::path_link(
                    &mut s.wasi,
                    &mut gm,
                    old_dir,
                    old_flags,
                    old,
                    old_len,
                    new_dir,
                    new,
                    new_len,
                )
                .await?;
                if errno == 0 {
                    s.disk.files_left -= 1;
                }
                Ok(errno)
            })
        },
    )?;

    // Calls that change what a descriptor number refers to: forget what is
    // known about every descriptor, then do the call.
    linker.func_wrap_async(
        m,
        "fd_close",
        |mut c: Caller<'_, SandboxState<T>>, (fd,): (i32,)| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                s.disk.kinds.clear();
                p1::fd_close(&mut s.wasi, &mut GuestMemory::Unshared(mem), fd).await
            })
        },
    )?;
    linker.func_wrap_async(
        m,
        "fd_renumber",
        |mut c: Caller<'_, SandboxState<T>>, (from, to): (i32, i32)| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                s.disk.kinds.clear();
                p1::fd_renumber(&mut s.wasi, &mut GuestMemory::Unshared(mem), from, to).await
            })
        },
    )?;
    linker.func_wrap_async(
        m,
        "sock_accept",
        |mut c: Caller<'_, SandboxState<T>>, (fd, flags, out): (i32, i32, i32)| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                s.disk.kinds.clear();
                p1::sock_accept(&mut s.wasi, &mut GuestMemory::Unshared(mem), fd, flags, out)
            })
        },
    )?;

    linker.allow_shadowing(false);
    Ok(())
}

/// Charges `cost` host-call fuel per `poll_oneoff` subscription, whose host
/// work grows with their number (CVE-2026-115380). The call itself is
/// charged by the sandbox's call hook. Call after [`shadow_p1`].
pub(crate) fn charge_poll_p1<T: Send + 'static>(
    linker: &mut Linker<SandboxState<T>>,
    cost: u64,
) -> wasmtime::Result<()> {
    linker.allow_shadowing(true);
    linker.func_wrap_async(
        "wasi_snapshot_preview1",
        "poll_oneoff",
        move |mut c: Caller<'_, SandboxState<T>>, (input, out, n, events): (i32, i32, i32, i32)| {
            Box::new(async move {
                let (mem, s) = split(&mut c)?;
                s.charge_host_fuel(cost.saturating_mul(u64::from(n as u32)));
                p1::poll_oneoff(
                    &mut s.wasi,
                    &mut GuestMemory::Unshared(mem),
                    input,
                    out,
                    n,
                    events,
                )
                .await
            })
        },
    )?;
    linker.allow_shadowing(false);
    Ok(())
}

/// The guest's memory and the run's state, borrowed together, prepared as
/// wiggle's own wrapper prepares them (including the per-call hostcall fuel,
/// without which every call fails with `ENOMEM`).
fn split<'a, T>(
    c: &'a mut Caller<'_, SandboxState<T>>,
) -> wasmtime::Result<(&'a mut [u8], &'a mut SandboxState<T>)> {
    let Some(Extern::Memory(memory)) = c.get_export("memory") else {
        return Err(wasmtime::Error::msg("guest does not export `memory`"));
    };
    let fuel = c.as_context_mut().hostcall_fuel();
    let (mem, s) = memory.data_and_store_mut(c);
    s.wasi.set_hostcall_fuel(fuel);
    Ok((mem, s))
}

/// Total length of the guest's iovec array, or 0 when it is out of bounds
/// (the real call then fails with `EFAULT` and writes nothing).
fn iovec_bytes(mem: &[u8], iovs: i32, n: i32) -> u64 {
    let start = iovs as u32 as usize;
    let Some(table) = (n as u32 as usize)
        .checked_mul(8)
        .and_then(|len| mem.get(start..start.checked_add(len)?))
    else {
        return 0;
    };
    let (iovecs, _) = table.as_chunks::<8>();
    iovecs
        .iter()
        .map(|iov| u64::from(u32::from_le_bytes([iov[4], iov[5], iov[6], iov[7]])))
        .sum()
}

/// The byte count the real call stored at `out`.
fn written(gm: &GuestMemory<'_>, out: i32) -> u64 {
    gm.read(GuestPtr::<u32>::new(out as u32))
        .map_or(0, u64::from)
}

async fn is_file<T>(s: &mut SandboxState<T>, gm: &mut GuestMemory<'_>, fd: i32) -> bool {
    if let Some(&known) = s.disk.kinds.get(&fd) {
        return known;
    }
    let file = matches!(
        s.wasi.fd_filestat_get(gm, Fd::from(fd as u32)).await,
        Ok(st) if st.filetype == Filetype::RegularFile
    );
    s.disk.kinds.insert(fd, file);
    file
}

async fn exists<T>(
    s: &mut SandboxState<T>,
    gm: &mut GuestMemory<'_>,
    dir: i32,
    path: i32,
    len: i32,
) -> bool {
    let path = GuestPtr::<str>::new((path as u32, len as u32));
    s.wasi
        .path_filestat_get(gm, Fd::from(dir as u32), Lookupflags::empty(), path)
        .await
        .is_ok()
}
