//! Values that cross from the guest into the host.
//!
//! Host functions are the sandbox's weakest point: they run with full process
//! rights, and every pointer, length, index and byte the guest passes them is
//! chosen by an attacker (RLBox, Narayan et al., USENIX Security 2020, calls
//! this the "tainted data" problem). [`Tainted`] marks such values so that
//! using one without checking it is a visible, greppable act.
//!
//! Guest memory cannot change while a host function runs: shared memories
//! (the Wasm threads proposal) are not compiled in, so the only thread that
//! can write the guest's memory is the one running the host function. A
//! double fetch (check one read, use another) can therefore only come from
//! the host reading the same range twice. Read once with [`read_guest`] and
//! check the copy.

use std::fmt;

use wasmtime::{Caller, Extern, Memory};

use crate::error::Violation;
use crate::sandbox::SandboxState;

/// A value that came from the guest and has not been checked yet.
///
/// It has no `Deref`: the host gets the value out only through
/// [`Tainted::verify`], which runs a check, or [`Tainted::into_unverified`],
/// which says in the code that no check was needed.
///
/// ```
/// use hostbound::Tainted;
///
/// let index = Tainted::new(7_u32);                 // e.g. a host function argument
/// let slot = index.below(16).expect("in range");   // checked: 7 < 16
/// assert_eq!(slot, 7);
/// assert!(Tainted::new(99_u32).below(16).is_err());
/// ```
#[must_use = "a tainted value is useless until it is verified"]
pub struct Tainted<T>(T);

impl<T> Tainted<T> {
    /// Marks `value` as coming from the guest. Wrap host function arguments
    /// with this before using them.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Runs `check` on the value and returns what it returns. Put every
    /// condition the host relies on (ranges, formats, allowed names) in
    /// `check`.
    pub fn verify<U, E>(self, check: impl FnOnce(T) -> Result<U, E>) -> Result<U, E> {
        check(self.0)
    }

    /// Returns the value without a check. Use it only where any value is
    /// safe, such as bytes copied into a log, and say why at the call site.
    pub fn into_unverified(self) -> T {
        self.0
    }

    /// Borrows the value without a check, for logging or error messages.
    pub fn as_unverified(&self) -> &T {
        &self.0
    }

    /// Applies `f` to the value; the result stays tainted.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Tainted<U> {
        Tainted(f(self.0))
    }
}

macro_rules! below {
    ($($t:ty),*) => {$(
        impl Tainted<$t> {
            /// The value if it is less than `bound`; otherwise an error the
            /// host function can return to stop the guest.
            pub fn below(self, bound: $t) -> wasmtime::Result<$t> {
                if self.0 < bound {
                    Ok(self.0)
                } else {
                    Err(wasmtime::Error::msg(format!(
                        "guest value {} is out of range (must be below {bound})",
                        self.0
                    )))
                }
            }
        }
    )*};
}
below!(u32, u64, usize);

impl<T> fmt::Debug for Tainted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Guest data can be large or hostile (terminal escapes); don't print it.
        f.write_str("Tainted(..)")
    }
}

fn guest_memory<T>(caller: &mut Caller<'_, SandboxState<T>>) -> wasmtime::Result<Memory> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmtime::Error::msg("guest does not export `memory`"))
}

/// Copies `len` bytes at `ptr` out of the guest's exported `memory`, once,
/// and returns the copy as [`Tainted`].
///
/// Refuses requests larger than the policy's `max_hostcall_bytes` before
/// allocating (the run reports [`Violation::HostcallTooLarge`]), and refuses
/// ranges outside the memory, including ones where `ptr + len` overflows.
pub fn read_guest<T>(
    caller: &mut Caller<'_, SandboxState<T>>,
    ptr: u32,
    len: u32,
) -> wasmtime::Result<Tainted<Vec<u8>>> {
    let len = len as usize;
    let limit = caller.data().max_hostcall_bytes();
    if len > limit {
        return Err(caller.data_mut().record(Violation::HostcallTooLarge {
            limit,
            requested: Some(len),
        }));
    }
    let memory = guest_memory(caller)?;
    let mut buf = vec![0; len];
    memory
        .read(&caller, ptr as usize, &mut buf)
        .map_err(|_| wasmtime::Error::msg("guest pointer out of bounds"))?;
    Ok(Tainted(buf))
}

/// Like [`read_guest`], and also checks that the bytes are UTF-8. The text is
/// still [`Tainted`]: valid UTF-8 can still be `../../etc/passwd`.
pub fn read_guest_str<T>(
    caller: &mut Caller<'_, SandboxState<T>>,
    ptr: u32,
    len: u32,
) -> wasmtime::Result<Tainted<String>> {
    let bytes = read_guest(caller, ptr, len)?.0;
    String::from_utf8(bytes)
        .map(Tainted)
        .map_err(|_| wasmtime::Error::msg("guest string is not UTF-8"))
}

/// Copies `data` into the guest's exported `memory` at `ptr`. Refuses ranges
/// outside the memory, including ones where `ptr + data.len()` overflows, and
/// writes nothing in that case.
pub fn write_guest_bytes<T>(
    caller: &mut Caller<'_, SandboxState<T>>,
    ptr: u32,
    data: &[u8],
) -> wasmtime::Result<()> {
    let memory = guest_memory(caller)?;
    memory
        .write(caller, ptr as usize, data)
        .map_err(|_| wasmtime::Error::msg("guest pointer out of bounds"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn below_checks_the_bound() {
        assert_eq!(Tainted::new(3_u64).below(4).ok(), Some(3));
        assert!(Tainted::new(4_u64).below(4).is_err());
        assert!(Tainted::new(usize::MAX).below(usize::MAX).is_err());
    }

    #[test]
    fn verify_and_map_keep_or_release_the_value() {
        let t = Tainted::new("../etc").map(str::len);
        assert_eq!(*t.as_unverified(), 6);
        let r: Result<usize, &str> = t.verify(|n| if n < 4 { Ok(n) } else { Err("long") });
        assert_eq!(r, Err("long"));
    }

    #[test]
    fn debug_does_not_print_guest_data() {
        assert_eq!(format!("{:?}", Tainted::new("\x1b[2J")), "Tainted(..)");
    }
}
