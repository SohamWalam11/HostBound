//! Coarse WASI clocks ([`Policy::clock_resolution_ns`]).
//!
//! Timing side channels, Spectre among them, need a fine timer: the attacker
//! times a memory access to tell a cache hit from a miss (tens of
//! nanoseconds). A Wasm guest has no threads here (shared memories are not
//! compiled in), so its only timers are the WASI clocks. Browsers answered
//! Spectre by coarsening `performance.now()`; this does the same.
//!
//! Rounding alone is not enough: a guest can spin until the clock ticks over
//! and then count loop iterations to the next tick, recovering the lost
//! precision ("clock edge" attacks, Schwarz et al., *Fantastic Timers and
//! Where to Find Them*, FC 2017). So each tick boundary is moved by a secret
//! random offset within its interval: the reported value is still a multiple
//! of the resolution and never goes backwards, but the guest cannot tell
//! where inside an interval a tick happens.
//!
//! [`Policy::clock_resolution_ns`]: crate::Policy::clock_resolution_ns

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wasmtime_wasi::{HostMonotonicClock, HostWallClock, WasiCtxBuilder};

/// Ticks of `res` nanoseconds whose boundaries are moved by secret offsets.
struct Jittered {
    res: u64,
    /// Randomly keyed (std's `RandomState` seeds from the OS) and fresh per
    /// run, so offsets cannot be learned in one run and reused in another.
    key: RandomState,
}

impl Jittered {
    fn new(res: u64) -> Self {
        Self {
            res: res.max(1),
            key: RandomState::new(),
        }
    }

    /// Start of tick `k`: somewhere in `[k * res, (k + 1) * res)`.
    fn boundary(&self, k: u64) -> u64 {
        let offset = self.key.hash_one(k) % self.res;
        k.saturating_mul(self.res).saturating_add(offset)
    }

    /// `t` (true nanoseconds) as a multiple of `res`: the start of the last
    /// tick whose boundary `t` has passed. Monotonic in `t`, because every
    /// boundary lies inside its own interval.
    fn round(&self, t: u64) -> u64 {
        let k = t / self.res;
        let k = if t >= self.boundary(k) {
            k
        } else {
            k.saturating_sub(1)
        };
        k.saturating_mul(self.res)
    }
}

struct WallClock(Jittered);

impl HostWallClock for WallClock {
    fn resolution(&self) -> Duration {
        Duration::from_nanos(self.0.res)
    }

    fn now(&self) -> Duration {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Duration::from_nanos(self.0.round(u64::try_from(t).unwrap_or(u64::MAX)))
    }
}

struct MonotonicClock {
    ticks: Jittered,
    start: Instant,
}

impl HostMonotonicClock for MonotonicClock {
    fn resolution(&self) -> u64 {
        self.ticks.res
    }

    fn now(&self) -> u64 {
        let t = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.ticks.round(t)
    }
}

/// Replaces the host clocks in `b` with ones that tick every `res`
/// nanoseconds, at secretly jittered boundaries.
pub(crate) fn apply(b: &mut WasiCtxBuilder, res: u64) {
    b.wall_clock(WallClock(Jittered::new(res)))
        .monotonic_clock(MonotonicClock {
            ticks: Jittered::new(res),
            start: Instant::now(),
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_is_a_monotonic_multiple_of_the_resolution() {
        let j = Jittered::new(1_000);
        let mut last = 0;
        for t in (0..200_000).step_by(7) {
            let r = j.round(t);
            assert_eq!(r % 1_000, 0);
            assert!(r <= t && t - r < 2_000, "t={t} r={r}");
            assert!(r >= last, "went backwards at {t}");
            last = r;
        }
    }

    #[test]
    fn tick_edges_are_not_at_multiples_of_the_resolution() {
        // With plain rounding every tick would happen at t % res == 0.
        let j = Jittered::new(1_000);
        let edges: Vec<u64> = (0..100_000_u64)
            .filter(|&t| t > 0 && j.round(t) != j.round(t - 1))
            .map(|t| t % 1_000)
            .collect();
        assert!(edges.len() > 90, "{}", edges.len());
        assert!(edges.iter().filter(|&&e| e == 0).count() < 10);
    }

    #[test]
    fn huge_times_do_not_overflow() {
        let j = Jittered::new(3);
        assert_eq!(j.round(u64::MAX) % 3, 0);
    }
}
