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
//!   charges and releases, of any length: `new` establishes the invariant
//!   and `charge` and `release` each keep it from every state that satisfies
//!   it (an inductive proof, so no unwinding bound);
//! - two runs sharing a [`SharedBudget`](crate::SharedBudget) never take
//!   more than its limit between them, each stays within its own budget, and
//!   everything returns to the shared budget when the runs end;
//! - growth past a memory's or table's own maximum is refused without
//!   charging the budget (the guest sees -1);
//! - each numeric policy field is classified bad if and only if its value is
//!   out of range; that `Policy::validate` then reports exactly those fields,
//!   all at once, is checked as a randomized test only, because Kani cannot
//!   explore its message formatting in reasonable time.

#![allow(clippy::field_reassign_with_default)]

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
    // Bounds the drop of a `Violation`, whose import list Kani cannot size.
    #[cfg_attr(kani, kani::unwind(3))]
    fn growth_past_the_declared_maximum_is_refused_uncharged() {
        let limit: u64 = any();
        let (current, desired, maximum): (usize, usize, usize) = (any(), any(), any());
        if desired <= maximum {
            continue;
        }
        let mut l = Limiter::new(HostBudget::new(limit), any(), 1, 1, 1);
        // The Wasmtime `ResourceLimiter` methods only map these results' errors.
        assert!(matches!(l.grow_memory(current, desired, Some(maximum)), Ok(false)));
        assert!(matches!(l.grow_table(current, desired, Some(maximum)), Ok(false)));
        assert_eq!(l.budget.used(), 0);
        assert!(l.violation.is_none());
    }
}

harness! {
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
        // The classification, proved for every value. Positional, so the
        // proof needs no string comparisons.
        let checks = p.numeric_checks();
        let [fuel, timeout, memory, instances, stack, module, clock, hostcall] =
            checks.map(|(_, out_of_range)| out_of_range);
        assert_eq!(fuel, p.fuel == 0);
        assert_eq!(timeout, p.timeout_ms == 0 || p.timeout_ms > MAX_TIMEOUT_MS);
        assert_eq!(memory, p.memory_budget_bytes < WASM_PAGE);
        assert_eq!(instances, p.max_instances == 0);
        assert_eq!(
            stack,
            !(MIN_STACK..=MAX_STACK).contains(&p.max_wasm_stack_bytes)
        );
        assert_eq!(module, p.max_module_bytes == 0);
        assert_eq!(clock, p.clock_resolution_ns == Some(0));
        assert_eq!(hostcall, p.max_hostcall_bytes == 0);
        // `validate` reports exactly the fields classified bad, all at once.
        // Its messages are formatted strings, which Kani cannot explore in
        // reasonable time, so this part runs as a randomized test only.
        #[cfg(not(kani))]
        {
            let reported: Vec<&str> = match p.validate() {
                Ok(()) => Vec::new(),
                Err(e) => e.problems.iter().map(|(f, _)| *f).collect(),
            };
            let expected: Vec<&str> = checks
                .iter()
                .filter(|(_, out_of_range)| *out_of_range)
                .map(|(f, _)| *f)
                .collect();
            assert_eq!(reported, expected);
        }
    }
}

// The memory budget's invariant, `used <= peak <= limit`, for sequences of
// any length, by induction: `new` establishes it, and `charge` and
// `release` each keep it from every state that satisfies it. Unlike
// `budget_stays_within_its_limit`, which follows 4 operations, these follow
// one. `charge` still needs a small unwinding bound: dropping its error runs
// the drop glue of every `Violation` variant, and CBMC unrolls the loop over
// a `Vec<DeniedImport>` without end unless told to stop. That variant is
// never built here, so a bound of 2 holds (the unwinding assertion checks it).

harness! {
    fn new_budget_satisfies_the_invariant() {
        let b = HostBudget::new(any());
        assert!(b.invariant());
        assert_eq!(b.used(), 0);
    }
}

harness! {
    #[cfg_attr(kani, kani::unwind(2))]
    fn charge_keeps_the_invariant() {
        let Some(mut b) = HostBudget::from_parts(any(), any(), any()) else {
            continue;
        };
        let (before, n) = (b.used(), any::<u64>());
        match b.charge(n) {
            Ok(()) => {
                assert_eq!(b.used(), before + n);
                assert!(b.peak() >= b.used());
            }
            Err(_) => assert_eq!(b.used(), before),
        }
        assert!(b.invariant());
    }
}

harness! {
    fn release_keeps_the_invariant() {
        let Some(mut b) = HostBudget::from_parts(any(), any(), any()) else {
            continue;
        };
        let (before, peak, n) = (b.used(), b.peak(), any::<u64>());
        b.release(n);
        assert_eq!(b.used(), before.saturating_sub(n));
        assert_eq!(b.peak(), peak);
        assert!(b.invariant());
    }
}
