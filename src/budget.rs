//! One byte budget shared by guest memory growth and host allocations.
//!
//! Wasmtime's `ResourceLimiter` sees only linear memories and tables. It
//! does not see bytes a host function allocates for the guest, which is the
//! bug class behind GHSA-852m-cvvp-9p4w. [`HostBudget`] lets host functions
//! charge those bytes against the same quota the limiter uses, so one number
//! bounds the guest's total cost to the host.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::Violation;

/// Byte quota for one run.
#[derive(Debug, Clone)]
pub struct HostBudget {
    limit: u64,
    used: u64,
    peak: u64,
}

impl HostBudget {
    /// A budget of `limit` bytes with nothing used.
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            used: 0,
            peak: 0,
        }
    }

    /// Reserves `bytes`. Fails without changing anything if the budget would
    /// be exceeded.
    pub fn charge(&mut self, bytes: u64) -> Result<(), Violation> {
        match self.used.checked_add(bytes) {
            Some(total) if total <= self.limit => {
                self.used = total;
                self.peak = self.peak.max(total);
                Ok(())
            }
            _ => Err(Violation::MemoryBudget {
                limit: self.limit,
                used: self.used,
                requested: bytes,
            }),
        }
    }

    /// Returns `bytes` to the budget. Releasing more than was charged
    /// saturates at zero.
    pub fn release(&mut self, bytes: u64) {
        self.used = self.used.saturating_sub(bytes);
    }

    /// Configured limit.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Bytes currently charged.
    pub fn used(&self) -> u64 {
        self.used
    }

    /// Bytes still available.
    pub fn remaining(&self) -> u64 {
        self.limit - self.used
    }

    /// Highest `used` value seen.
    pub fn peak(&self) -> u64 {
        self.peak
    }

    /// The invariant every operation keeps: `used <= peak <= limit`.
    #[cfg(any(kani, test))]
    pub(crate) fn invariant(&self) -> bool {
        self.used <= self.peak && self.peak <= self.limit
    }

    /// A budget in any state that satisfies the invariant, or `None`. A proof
    /// that one operation keeps the invariant from such a state covers every
    /// state that any sequence of operations, of any length, can reach.
    #[cfg(any(kani, test))]
    pub(crate) fn from_parts(limit: u64, used: u64, peak: u64) -> Option<Self> {
        let b = Self { limit, used, peak };
        b.invariant().then_some(b)
    }
}

/// A byte budget shared by every run of the sandboxes given it
/// ([`Sandbox::share_budget`](crate::Sandbox::share_budget)).
///
/// Each run's own [`HostBudget`] bounds one guest; this bounds all of them
/// together, so a thousand sandboxes with 64 MiB each cannot take 64 GiB.
/// Every byte a run charges is charged here too, and everything the run
/// still holds is returned when it ends. A run that would push the total
/// past the limit stops with [`Violation::SharedBudget`]. Cloning gives
/// another handle to the same budget.
#[derive(Debug, Clone)]
pub struct SharedBudget(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    limit: u64,
    used: AtomicU64,
    peak: AtomicU64,
}

impl SharedBudget {
    /// A shared budget of `limit` bytes with nothing used.
    pub fn new(limit: u64) -> Self {
        Self(Arc::new(Shared {
            limit,
            used: AtomicU64::new(0),
            peak: AtomicU64::new(0),
        }))
    }

    /// Configured limit.
    pub fn limit(&self) -> u64 {
        self.0.limit
    }

    /// Bytes charged by runs in progress.
    pub fn used(&self) -> u64 {
        self.0.used.load(Ordering::Acquire)
    }

    /// Highest `used` value seen.
    pub fn peak(&self) -> u64 {
        self.0.peak.load(Ordering::Acquire)
    }

    /// Reserves `bytes`, or fails without changing anything.
    pub(crate) fn charge(&self, bytes: u64) -> Result<(), Violation> {
        let s = &self.0;
        let mut used = s.used.load(Ordering::Acquire);
        loop {
            let total = match used.checked_add(bytes) {
                Some(total) if total <= s.limit => total,
                _ => {
                    return Err(Violation::SharedBudget {
                        limit: s.limit,
                        used,
                        requested: bytes,
                    });
                }
            };
            match s
                .used
                .compare_exchange_weak(used, total, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    s.peak.fetch_max(total, Ordering::AcqRel);
                    return Ok(());
                }
                Err(now) => used = now,
            }
        }
    }

    /// Returns `bytes`, saturating at zero.
    pub(crate) fn release(&self, bytes: u64) {
        let used = &self.0.used;
        let mut now = used.load(Ordering::Acquire);
        while let Err(seen) = used.compare_exchange_weak(
            now,
            now.saturating_sub(bytes),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            now = seen;
        }
    }
}

/// Wasmtime `ResourceLimiter` that charges growth to a [`HostBudget`].
#[derive(Debug)]
pub(crate) struct Limiter {
    pub(crate) budget: HostBudget,
    pub(crate) max_table_elements: u64,
    pub(crate) max_instances: usize,
    pub(crate) max_tables: usize,
    pub(crate) max_memories: usize,
    /// The budget shared with other runs, if any.
    pub(crate) shared: Option<SharedBudget>,
    /// Growth charged but not yet confirmed, refunded if Wasmtime reports the
    /// growth failed.
    pending: u64,
    /// The first violation seen, kept because Wasmtime may wrap the error.
    pub(crate) violation: Option<Violation>,
    /// Fuel charged for host calls ([`Policy::host_call_fuel`]), counted
    /// apart from the store's fuel, which a call hook cannot change.
    ///
    /// [`Policy::host_call_fuel`]: crate::Policy::host_call_fuel
    pub(crate) host_fuel: u64,
}

/// Approximate host bytes per table element (one pointer), matching
/// Wasmtime's own accounting.
const TABLE_ELEMENT_BYTES: u64 = std::mem::size_of::<usize>() as u64;

impl Limiter {
    pub(crate) fn new(
        budget: HostBudget,
        max_table_elements: u64,
        max_instances: usize,
        max_tables: usize,
        max_memories: usize,
    ) -> Self {
        Self {
            budget,
            max_table_elements,
            max_instances,
            max_tables,
            max_memories,
            shared: None,
            pending: 0,
            violation: None,
            host_fuel: 0,
        }
    }

    fn fail(&mut self, v: Violation) -> wasmtime::Error {
        self.violation.get_or_insert_with(|| v.clone());
        wasmtime::Error::new(v)
    }

    /// Charges this run's budget and the shared one, or neither.
    pub(crate) fn charge(&mut self, bytes: u64) -> Result<(), Violation> {
        self.budget.charge(bytes)?;
        if let Some(shared) = &self.shared
            && let Err(v) = shared.charge(bytes)
        {
            self.budget.release(bytes);
            return Err(v);
        }
        Ok(())
    }

    /// Returns up to `bytes` to this run's budget and the same amount to the
    /// shared one.
    pub(crate) fn release(&mut self, bytes: u64) {
        let returned = bytes.min(self.budget.used());
        self.budget.release(returned);
        if let Some(shared) = &self.shared {
            shared.release(returned);
        }
    }

    fn charge_growth(&mut self, bytes: u64) -> Result<bool, Violation> {
        self.charge(bytes)?;
        self.pending = bytes;
        Ok(true)
    }

    /// Decides a memory growth: `Ok(false)` past the memory's own maximum,
    /// `Ok(true)` once charged, `Err` over budget. Kept free of Wasmtime's
    /// error type so the proofs can check it.
    pub(crate) fn grow_memory(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, Violation> {
        if beyond(desired, maximum) {
            return Ok(false);
        }
        let delta = (desired as u64).saturating_sub(current as u64);
        self.charge_growth(delta)
    }

    /// Decides a table growth, as [`grow_memory`](Self::grow_memory) does,
    /// also refusing more elements than the policy allows.
    pub(crate) fn grow_table(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, Violation> {
        if beyond(desired, maximum) {
            return Ok(false);
        }
        let desired = desired as u64;
        if desired > self.max_table_elements {
            return Err(Violation::TableLimit {
                limit: self.max_table_elements,
                requested: desired,
            });
        }
        let delta = desired.saturating_sub(current as u64);
        self.charge_growth(delta.saturating_mul(TABLE_ELEMENT_BYTES))
    }

    fn refund_pending(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        self.release(pending);
    }
}

/// The run is over: what it still holds goes back to the shared budget.
impl Drop for Limiter {
    fn drop(&mut self) {
        if let Some(shared) = &self.shared {
            shared.release(self.budget.used());
        }
    }
}

/// Growth past the memory's or table's own maximum fails whatever the
/// budget says, and the spec gives the guest -1 for it rather than a trap.
/// Refusing it here keeps it off the budget and out of the violations, so
/// `memory.grow` and `table.grow` behave as in every other runtime.
fn beyond(desired: usize, maximum: Option<usize>) -> bool {
    maximum.is_some_and(|m| desired > m)
}

impl wasmtime::ResourceLimiter for Limiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.grow_memory(current, desired, maximum)
            .map_err(|v| self.fail(v))
    }

    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.refund_pending();
        Ok(())
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.grow_table(current, desired, maximum)
            .map_err(|v| self.fail(v))
    }

    fn table_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.refund_pending();
        Ok(())
    }

    fn instances(&self) -> usize {
        self.max_instances
    }

    fn tables(&self) -> usize {
        self.max_tables
    }

    fn memories(&self) -> usize {
        self.max_memories
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::ResourceLimiter;

    #[test]
    fn charge_and_release() {
        let mut b = HostBudget::new(100);
        b.charge(60).unwrap();
        assert_eq!(b.remaining(), 40);
        assert!(b.charge(41).is_err());
        assert_eq!(b.used(), 60, "failed charge must not change usage");
        b.release(60);
        b.charge(100).unwrap();
        assert_eq!(b.peak(), 100);
    }

    #[test]
    fn charge_overflow_is_refused() {
        let mut b = HostBudget::new(u64::MAX);
        b.charge(u64::MAX).unwrap();
        assert!(b.charge(1).is_err());
    }

    #[test]
    fn release_saturates() {
        let mut b = HostBudget::new(10);
        b.release(5);
        assert_eq!(b.used(), 0);
    }

    #[test]
    fn limiter_refunds_failed_growth() {
        let mut l = Limiter::new(HostBudget::new(1000), 10, 1, 1, 1);
        assert!(l.memory_growing(0, 400, None).unwrap());
        l.memory_grow_failed(wasmtime::Error::msg("os said no"))
            .unwrap();
        assert_eq!(l.budget.used(), 0);
    }

    #[test]
    fn shared_budget_bounds_runs_together_and_is_returned_at_the_end() {
        let shared = SharedBudget::new(1000);
        let run = |limit| {
            let mut l = Limiter::new(HostBudget::new(limit), 10, 1, 1, 1);
            l.shared = Some(shared.clone());
            l
        };
        let mut a = run(800);
        let mut b = run(800);
        assert!(a.memory_growing(0, 600, None).unwrap());
        // b is within its own 800 but the two together would pass 1000.
        assert!(b.memory_growing(0, 600, None).is_err());
        assert!(matches!(b.violation, Some(Violation::SharedBudget { .. })));
        assert_eq!(
            b.budget.used(),
            0,
            "a refused charge leaves b's budget alone"
        );
        assert!(b.memory_growing(0, 400, None).unwrap());
        assert_eq!(shared.used(), 1000);
        a.release(100);
        assert_eq!(shared.used(), 900);
        drop(a);
        assert_eq!(shared.used(), 400);
        drop(b);
        assert_eq!(shared.used(), 0);
        assert_eq!(shared.peak(), 1000);
    }

    #[test]
    fn limiter_blocks_large_table() {
        let mut l = Limiter::new(HostBudget::new(u64::MAX), 10, 1, 1, 1);
        assert!(l.table_growing(0, 11, None).is_err());
        assert!(matches!(l.violation, Some(Violation::TableLimit { .. })));
    }
}
