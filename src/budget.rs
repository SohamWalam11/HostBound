//! One byte budget shared by guest memory growth and host allocations.
//!
//! Wasmtime's `ResourceLimiter` sees only linear memories and tables. It
//! does not see bytes a host function allocates for the guest, which is the
//! bug class behind GHSA-852m-cvvp-9p4w. [`HostBudget`] lets host functions
//! charge those bytes against the same quota the limiter uses, so one number
//! bounds the guest's total cost to the host.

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
}

/// Wasmtime `ResourceLimiter` that charges growth to a [`HostBudget`].
#[derive(Debug)]
pub(crate) struct Limiter {
    pub(crate) budget: HostBudget,
    pub(crate) max_table_elements: u64,
    pub(crate) max_instances: usize,
    pub(crate) max_tables: usize,
    pub(crate) max_memories: usize,
    /// Growth charged but not yet confirmed, refunded if Wasmtime reports the
    /// growth failed.
    pending: u64,
    /// The first violation seen, kept because Wasmtime may wrap the error.
    pub(crate) violation: Option<Violation>,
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
            pending: 0,
            violation: None,
        }
    }

    fn fail(&mut self, v: Violation) -> wasmtime::Error {
        self.violation.get_or_insert_with(|| v.clone());
        wasmtime::Error::new(v)
    }

    fn charge_growth(&mut self, bytes: u64) -> wasmtime::Result<bool> {
        match self.budget.charge(bytes) {
            Ok(()) => {
                self.pending = bytes;
                Ok(true)
            }
            Err(v) => Err(self.fail(v)),
        }
    }

    fn refund_pending(&mut self) {
        self.budget.release(std::mem::take(&mut self.pending));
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
        if beyond(desired, maximum) {
            return Ok(false);
        }
        let delta = (desired as u64).saturating_sub(current as u64);
        self.charge_growth(delta)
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
        if beyond(desired, maximum) {
            return Ok(false);
        }
        let desired = desired as u64;
        if desired > self.max_table_elements {
            return Err(self.fail(Violation::TableLimit {
                limit: self.max_table_elements,
                requested: desired,
            }));
        }
        let delta = desired.saturating_sub(current as u64);
        self.charge_growth(delta.saturating_mul(TABLE_ELEMENT_BYTES))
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
    fn limiter_blocks_large_table() {
        let mut l = Limiter::new(HostBudget::new(u64::MAX), 10, 1, 1, 1);
        assert!(l.table_growing(0, 11, None).is_err());
        assert!(matches!(l.violation, Some(Violation::TableLimit { .. })));
    }
}
