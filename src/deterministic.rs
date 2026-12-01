//! Reproducible WASI clocks and randomness ([`Policy::deterministic_seed`]).
//!
//! [`Policy::deterministic_seed`]: crate::Policy::deterministic_seed

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use wasmtime_wasi::random::Deterministic;
use wasmtime_wasi::{HostMonotonicClock, HostWallClock, WasiCtxBuilder};

/// 2000-01-01T00:00:00Z as seconds since the Unix epoch.
const Y2K_UNIX_SECS: u64 = 946_684_800;
/// Bytes of the random stream before it repeats.
const STREAM_BYTES: usize = 64 * 1024;

/// Nanoseconds elapsed on the virtual clocks; each read advances it by 1 µs,
/// so a guest that waits for time to pass still makes progress.
#[derive(Clone, Default)]
struct Ticks(Arc<AtomicU64>);

impl Ticks {
    fn next(&self) -> u64 {
        self.0.fetch_add(1_000, Ordering::Relaxed) + 1_000
    }
}

struct WallClock(Ticks);

impl HostWallClock for WallClock {
    fn resolution(&self) -> Duration {
        Duration::from_micros(1)
    }
    fn now(&self) -> Duration {
        Duration::from_secs(Y2K_UNIX_SECS) + Duration::from_nanos(self.0.next())
    }
}

struct MonotonicClock(Ticks);

impl HostMonotonicClock for MonotonicClock {
    fn resolution(&self) -> u64 {
        1_000
    }
    fn now(&self) -> u64 {
        self.0.next()
    }
}

/// SplitMix64: a small, well-distributed generator for expanding the seed.
fn stream(seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(STREAM_BYTES);
    while out.len() < STREAM_BYTES {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out
}

/// Replaces the host clocks and generators in `b` with seeded, virtual ones.
pub(crate) fn apply(b: &mut WasiCtxBuilder, seed: u64) {
    let ticks = Ticks::default();
    b.wall_clock(WallClock(ticks.clone()))
        .monotonic_clock(MonotonicClock(ticks))
        .secure_random(Deterministic::new(stream(seed)))
        .insecure_random(Deterministic::new(stream(!seed)))
        .insecure_random_seed(u128::from(seed));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_depends_only_on_seed() {
        assert_eq!(stream(7), stream(7));
        assert_ne!(stream(7), stream(8));
        assert_eq!(stream(7).len(), STREAM_BYTES);
    }

    #[test]
    fn clocks_advance_per_read() {
        let t = Ticks::default();
        let wall = WallClock(t.clone());
        let mono = MonotonicClock(t);
        let a = wall.now();
        let b = mono.now();
        assert_eq!(
            a,
            Duration::from_secs(Y2K_UNIX_SECS) + Duration::from_micros(1)
        );
        assert_eq!(b, 2_000);
    }
}
