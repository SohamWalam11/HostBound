//! Proofs of the budget and policy invariants.
//!
//! Under [Kani](https://model-checking.github.io/kani/) (`cargo kani`, run by
//! `.github/workflows/kani.yml`) every harness is a proof: `any()` stands for
//! every possible value. Under `cargo test` the same harnesses run as
//! randomized tests, so they also build and run on hosts Kani does not
//! support (Windows); there `any()` draws values biased toward the edges
//! (0, 1, `MAX`, page and limit boundaries).
//!
//! Proved:
//! - the memory budget never goes above its limit or below zero, and `peak`
//!   stays between the current use and the limit, whatever the sequence of
//!   charges and releases;
//! - two runs sharing a [`SharedBudget`](crate::SharedBudget) never take
//!   more than its limit between them, each stays within its own budget, and
//!   everything returns to the shared budget when the runs end;
//! - growth past a memory's or table's own maximum is refused without
//!   charging the budget (the guest sees -1);
//! - `Policy::validate` reports a numeric field if and only if its value is
//!   out of range, and every bad field at once.

#![allow(clippy::field_reassign_with_default)]

use wasmtime::ResourceLimiter;

use crate::Policy;
use crate::budget::{HostBudget, Limiter, SharedBudget};
use crate::policy::{MAX_STACK, MAX_TIMEOUT_MS, MIN_STACK, WASM_PAGE};

#[cfg(kani)]
fn any<T: kani::Arbitrary>() -> T {
    kani::any()
}

#[cfg(not(kani))]
fn any<T: edges::Edgy>() -> T {
    T::draw()
}

#[cfg(not(kani))]
mod edges {
    use std::cell::Cell;

    thread_local!(static STATE: Cell<u64> = const { Cell::new(0x5eed) });

    fn next() -> u64 {
        STATE.with(|s| {
            let x = s.get().wrapping_add(0x9e37_79b9_7f4a_7c15);
            s.set(x);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        })
    }

    pub trait Edgy {
        fn draw() -> Self;
    }

    impl Edgy for u64 {
        fn draw() -> Self {
            const EDGES: [u64; 9] = [
                0,
                1,
                2,
                super::WASM_PAGE - 1,
                super::WASM_PAGE,
                super::MAX_TIMEOUT_MS,
                super::MAX_TIMEOUT_MS + 1,
                u64::MAX - 1,
                u64::MAX,
            ];
            match next() % 4 {
                0 => EDGES[(next() % EDGES.len() as u64) as usize],
                1 => next() % 1000,
                _ => next(),
            }
        }
    }

    impl Edgy for usize {
        fn draw() -> Self {
            const EDGES: [usize; 7] = [
                0,
                1,
                super::MIN_STACK - 1,
                super::MIN_STACK,
                super::MAX_STACK,
                super::MAX_STACK + 1,
                usize::MAX,
            ];
            if next().is_multiple_of(3) {
                EDGES[(next() % EDGES.len() as u64) as usize]
            } else {
                u64::draw() as usize
            }
        }
    }

    impl Edgy for bool {
        fn draw() -> Self {
            next().is_multiple_of(2)
        }
    }

    impl<T: Edgy> Edgy for Option<T> {
        fn draw() -> Self {
            bool::draw().then(T::draw)
        }
    }
}

/// Runs a harness once under Kani, many times as a test.
macro_rules! harness {
    ($(#[$m:meta])* fn $name:ident() $body:block) => {
        $(#[$m])*
        #[cfg_attr(kani, kani::proof)]
        #[cfg_attr(not(kani), test)]
        fn $name() {
            #[cfg(kani)]
            let runs = 1;
            #[cfg(not(kani))]
            let runs = 20_000;
            for _ in 0..runs $body
        }
    };
}

harness! {
    #[cfg_attr(kani, kani::unwind(5))]
    fn budget_stays_within_its_limit() {
        let limit: u64 = any();
        let mut b = HostBudget::new(limit);
        for _ in 0..4 {
            let n: u64 = any();
            let before = b.used();
            if any() {
                match b.charge(n) {
                    Ok(()) => assert_eq!(b.used(), before + n),
                    Err(_) => assert_eq!(b.used(), before),
                }
            } else {
                b.release(n);
                assert_eq!(b.used(), before.saturating_sub(n));
            }
            assert!(b.used() <= limit);
            assert_eq!(b.remaining(), limit - b.used());
            assert!(b.used() <= b.peak() && b.peak() <= limit);
        }
    }
}

harness! {
    #[cfg_attr(kani, kani::unwind(5))]
    fn shared_budget_bounds_runs_together() {
        let shared = SharedBudget::new(any());
        let run = || {
            let mut l = Limiter::new(HostBudget::new(any()), 1, 1, 1, 1);
            l.shared = Some(shared.clone());
            l
        };
        let mut runs = [run(), run()];
        for _ in 0..4 {
            let i = usize::from(any::<bool>());
            let n: u64 = any();
            let (own, all) = (runs[i].budget.used(), shared.used());
            if any() {
                match runs[i].charge(n) {
                    Ok(()) => {
                        assert_eq!(runs[i].budget.used(), own + n);
                        assert_eq!(shared.used(), all + n);
                    }
                    Err(_) => {
                        assert_eq!(runs[i].budget.used(), own);
                        assert_eq!(shared.used(), all);
                    }
                }
            } else {
                runs[i].release(n);
            }
            let held = runs[0].budget.used() + runs[1].budget.used();
            assert_eq!(shared.used(), held);
            assert!(shared.used() <= shared.limit());
            assert!(runs.iter().all(|l| l.budget.used() <= l.budget.limit()));
        }
        drop(runs);
        assert_eq!(shared.used(), 0);
    }
}

harness! {
    // The bound is for the error path of `unwrap`, which the guest never
    // reaches here but Kani must still unwind.
    #[cfg_attr(kani, kani::unwind(3))]
    fn growth_past_the_declared_maximum_is_refused_uncharged() {
        let limit: u64 = any();
        let (current, desired, maximum): (usize, usize, usize) = (any(), any(), any());
        if desired <= maximum {
            continue;
        }
        let mut l = Limiter::new(HostBudget::new(limit), any(), 1, 1, 1);
        assert!(!l.memory_growing(current, desired, Some(maximum)).unwrap());
        assert!(!l.table_growing(current, desired, Some(maximum)).unwrap());
        assert_eq!(l.budget.used(), 0);
        assert!(l.violation.is_none());
    }
}

harness! {
    #[cfg_attr(kani, kani::unwind(24))]
    fn validate_reports_exactly_the_bad_numeric_fields() {
        let mut p = Policy::default();
        p.fuel = any();
        p.timeout_ms = any();
        p.memory_budget_bytes = any();
        p.max_instances = any();
        p.max_wasm_stack_bytes = any();
        p.max_module_bytes = any();
        p.max_hostcall_bytes = any();
        p.clock_resolution_ns = any();
        let reported: Vec<&str> = match p.validate() {
            Ok(()) => Vec::new(),
            Err(e) => e.problems.iter().map(|(f, _)| *f).collect(),
        };
        let bad = |f: &str| reported.contains(&f);
        assert_eq!(bad("fuel"), p.fuel == 0);
        assert_eq!(
            bad("timeout_ms"),
            p.timeout_ms == 0 || p.timeout_ms > MAX_TIMEOUT_MS
        );
        assert_eq!(bad("memory_budget_bytes"), p.memory_budget_bytes < WASM_PAGE);
        assert_eq!(bad("max_instances"), p.max_instances == 0);
        assert_eq!(
            bad("max_wasm_stack_bytes"),
            !(MIN_STACK..=MAX_STACK).contains(&p.max_wasm_stack_bytes)
        );
        assert_eq!(bad("max_module_bytes"), p.max_module_bytes == 0);
        assert_eq!(bad("max_hostcall_bytes"), p.max_hostcall_bytes == 0);
        assert_eq!(bad("clock_resolution_ns"), p.clock_resolution_ns == Some(0));
        // Nothing else is reported for these fields.
        let numeric = [
            "fuel",
            "timeout_ms",
            "memory_budget_bytes",
            "max_instances",
            "max_wasm_stack_bytes",
            "max_module_bytes",
            "max_hostcall_bytes",
            "clock_resolution_ns",
        ];
        assert!(reported.iter().all(|f| numeric.contains(f)));
    }
}
