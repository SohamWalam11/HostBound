//! Random guests for differential testing of runtimes ([`differential_guest`]).
//!
//! The hostile suite checks known attacks one at a time. These guests instead
//! mix the operations containment depends on, at random: memory and table
//! growth up to and past their maximums, loads, stores and bulk operations at
//! the edges of memory, indirect calls through a table, trapping arithmetic,
//! and WASI calls with escape-style paths. Every result is folded into a hash
//! that the guest prints before it exits.
//!
//! Each guest is fully determined by its seed and stays within limits every
//! runtime is given (at most 64 pages, no loops that run long, nothing that
//! depends on time or randomness). So any two correct runtimes produce the
//! same exit status and the same stdout; a disagreement is a bug in one of
//! them, the approach of WADIFF (Zhou et al., ASE 2023) applied to
//! containment.

use std::fmt::Write as _;

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }

    /// `true` with probability `percent` / 100.
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// Paths a guest tries to open through the preopen at fd 3. None exists in a
/// fresh, empty preopen, so every correct runtime refuses all of them.
const PATHS: [&str; 6] = [
    "..",
    "../x",
    "/etc/passwd",
    "a/../../b",
    "missing-file",
    "sub/../../..",
];
/// Where those paths are stored, 16 bytes apart.
const PATH_BASE: u32 = 600;

/// The bytes a load or store of each width touches.
const WIDTHS: [(&str, &str, u32); 5] = [
    ("i32.load8_u", "i32.store8", 1),
    ("i32.load16_u", "i32.store16", 2),
    ("i32.load", "i32.store", 4),
    ("i64.load", "i64.store", 8),
    ("i64.load32_u", "i64.store32", 4),
];

/// An address `back` bytes before the end of memory.
fn from_end(back: u32) -> String {
    format!("(i32.sub (i32.mul (memory.size) (i32.const 65536)) (i32.const {back}))")
}

/// A WAT module for differential testing, determined by `seed`.
///
/// It imports `fd_write`, `path_open` and `random_get` from
/// `wasi_snapshot_preview1`, expects a preopened (empty) directory at fd 3,
/// exports `memory` and `_start`, prints one line (a 64-bit hash in hex),
/// and exits 0, unless one of its operations traps, which every correct
/// runtime then does at the same point.
pub fn differential_guest(seed: u64) -> String {
    let mut rng = Rng(seed);
    let max_pages = 2 + rng.below(63); // 2..=64
    let table_max = 2 + rng.below(49);
    let ops = 20 + rng.below(41);
    // About a third of the guests trap, at one chosen operation; every
    // other operation is one that cannot trap.
    let trap_at = rng.chance(35).then(|| rng.below(ops));
    let mut body = String::new();
    for i in 0..ops {
        if trap_at == Some(i) {
            trap(&mut rng, &mut body);
        } else {
            op(&mut rng, &mut body, table_max);
        }
    }

    let mut data = String::new();
    for (i, p) in PATHS.iter().enumerate() {
        let _ = writeln!(
            data,
            "  (data (i32.const {}) {p:?})",
            PATH_BASE + 16 * i as u32
        );
    }
    format!(
        r#"(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open"
    (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
  (type $k (func (result i32)))
  (memory (export "memory") 1 {max_pages})
  (table $t 2 {table_max} funcref)
  (elem (i32.const 0) $seven)
  (global $h (mut i64) (i64.const {seed}))
  (func $seven (type $k) (i32.const 7))
  (func $mix (param $v i64)
    (global.set $h (i64.mul (i64.xor (global.get $h) (local.get $v)) (i64.const 0x100000001b3))))
  (func $print (local $i i32) (local $v i64)
    (local.set $v (global.get $h))
    (local.set $i (i32.const 15))
    (loop $l
      (i32.store8 (i32.add (i32.const 800) (local.get $i))
        (i32.load8_u (i32.add (i32.const 780) (i32.wrap_i64 (i64.and (local.get $v) (i64.const 15))))))
      (local.set $v (i64.shr_u (local.get $v) (i64.const 4)))
      (local.set $i (i32.sub (local.get $i) (i32.const 1)))
      (br_if $l (i32.ge_s (local.get $i) (i32.const 0))))
    (i32.store8 (i32.const 816) (i32.const 10))
    (i32.store (i32.const 760) (i32.const 800))
    (i32.store (i32.const 764) (i32.const 17))
    (drop (call $write (i32.const 1) (i32.const 760) (i32.const 1) (i32.const 768))))
{data}  (data (i32.const 700) "x")
  (data (i32.const 780) "0123456789abcdef")
  (func (export "_start")
{body}    (call $print)))
"#
    )
}

fn w(out: &mut String, s: String) {
    out.push_str("    ");
    out.push_str(&s);
    out.push('\n');
}

/// Appends one random operation that cannot trap. Memory below 1024 holds
/// the guest's own data; operations stay out of it except `random_get`
/// (0..256, never read).
fn op(rng: &mut Rng, out: &mut String, table_max: u64) {
    match rng.below(12) {
        0 => {
            let n = rng.pick(&[0_i64, 1, 2, 3, 7, 16, 63, 64, 65_536, -1]);
            w(
                out,
                format!("(call $mix (i64.extend_i32_s (memory.grow (i32.const {n}))))"),
            );
        }
        1 => w(out, "(call $mix (i64.extend_i32_u (memory.size)))".into()),
        2 | 3 => {
            let (load, _, width) = rng.pick(&WIDTHS);
            let addr = address(rng, width);
            let v = if load.starts_with("i64") {
                format!("({load} {addr})")
            } else {
                format!("(i64.extend_i32_u ({load} {addr}))")
            };
            w(out, format!("(call $mix {v})"));
        }
        4 | 5 => {
            let (_, store, width) = rng.pick(&WIDTHS);
            let addr = address(rng, width);
            let v = rng.next();
            let value = if store.starts_with("i64") {
                format!("(i64.const {})", v as i64)
            } else {
                format!("(i32.const {})", v as i32)
            };
            w(out, format!("({store} {addr} {value})"));
        }
        6 => {
            let len = rng.pick(&[0_u32, 1, 7, 64, 300]);
            let dst = address(rng, len.max(1));
            w(
                out,
                format!(
                    "(memory.fill {dst} (i32.const {}) (i32.const {len}))",
                    rng.below(256)
                ),
            );
        }
        7 => {
            let len = rng.pick(&[0_u32, 1, 8, 100, 1000]);
            let dst = address(rng, len.max(1));
            let src = address(rng, len.max(1));
            w(out, format!("(memory.copy {dst} {src} (i32.const {len}))"));
        }
        8 => {
            let n = rng.pick(&[0_u64, 1, 5, table_max, u64::from(u32::MAX)]);
            w(
                out,
                format!(
                    "(call $mix (i64.extend_i32_s (table.grow $t (ref.null func) (i32.const {}))))",
                    n as u32 as i32
                ),
            );
        }
        9 => w(
            out,
            "(call $mix (i64.extend_i32_u (call_indirect $t (type $k) (i32.const 0))))".into(),
        ),
        10 => {
            let i = rng.below(PATHS.len() as u64) as usize;
            let (ptr, len) = (PATH_BASE + 16 * i as u32, PATHS[i].len());
            w(
                out,
                format!(
                    "(call $mix (i64.extend_i32_u (i32.eqz (call $open (i32.const 3) (i32.const 0) \
                     (i32.const {ptr}) (i32.const {len}) (i32.const 0) (i64.const 2) (i64.const 0) \
                     (i32.const 0) (i32.const 740)))))"
                ),
            );
        }
        _ => {
            if rng.chance(50) {
                // A one-byte write to stdout; every runtime's stdout gets it.
                w(out, "(i32.store (i32.const 720) (i32.const 700))".into());
                w(out, "(i32.store (i32.const 724) (i32.const 1))".into());
                w(
                    out,
                    "(call $mix (i64.extend_i32_u (call $write (i32.const 1) (i32.const 720) (i32.const 1) (i32.const 728))))"
                        .into(),
                );
            } else if rng.chance(60) {
                let len = rng.below(257);
                w(
                    out,
                    format!(
                        "(call $mix (i64.extend_i32_u (i32.eqz (call $random (i32.const 0) (i32.const {len})))))"
                    ),
                );
            } else {
                // Edge cases of arithmetic that must not trap.
                let e = rng.pick(&[
                    "(i64.rem_s (i64.const -9223372036854775808) (i64.const -1))",
                    "(i64.extend_i32_s (i32.rem_s (i32.const -2147483648) (i32.const -1)))",
                    "(i64.div_s (i64.const -9) (i64.const 2))",
                    "(i64.trunc_sat_f64_s (f64.const inf))",
                    "(i64.trunc_sat_f64_u (f64.const nan))",
                    "(i64.extend_i32_s (i32.trunc_sat_f32_s (f32.const -1e10)))",
                    "(i64.reinterpret_f64 (f64.min (f64.const -0) (f64.const 0)))",
                ]);
                w(out, format!("(call $mix {e})"));
            }
        }
    }
}

/// Appends an operation that must trap.
fn trap(rng: &mut Rng, out: &mut String) {
    let (load, store, width) = rng.pick(&WIDTHS);
    // An access that ends one byte past the end of memory.
    let past = from_end(width - 1);
    let s = match rng.below(8) {
        0 => format!("(drop ({load} {past}))"),
        1 => {
            let ty = if store.starts_with("i64") {
                "i64"
            } else {
                "i32"
            };
            format!("({store} {past} ({ty}.const 1))")
        }
        2 => format!("(memory.fill {} (i32.const 0) (i32.const 2))", from_end(1)),
        3 => format!(
            "(memory.copy (i32.const 1024) {} (i32.const 9))",
            from_end(8)
        ),
        // Slot 1 is null; slot `table.size` is out of bounds.
        4 => "(drop (call_indirect $t (type $k) (i32.const 1)))".into(),
        5 => "(drop (call_indirect $t (type $k) (table.size $t)))".into(),
        6 => rng
            .pick(&[
                "(drop (i32.div_s (i32.const -2147483648) (i32.const -1)))",
                "(drop (i32.div_u (i32.const 7) (i32.const 0)))",
                "(drop (i64.trunc_f64_s (f64.const nan)))",
                "(drop (i64.trunc_f64_u (f64.const -1)))",
            ])
            .into(),
        _ => "unreachable".into(),
    };
    w(out, s);
}

/// An in-bounds address for an access of `width` bytes: near the end of
/// memory or in the middle of the first page.
fn address(rng: &mut Rng, width: u32) -> String {
    if rng.chance(30) {
        return format!("(i32.const {})", 1024 + rng.below(60_000));
    }
    from_end(width + rng.pick(&[0_u32, 0, 1, 3, 100, 4000]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guests_are_valid_and_deterministic() {
        for seed in 0..300 {
            let wat = differential_guest(seed);
            assert_eq!(wat, differential_guest(seed));
            let bytes = wat::parse_str(&wat).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{wat}"));
            wasmparser::validate(&bytes).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{wat}"));
        }
        assert_ne!(differential_guest(1), differential_guest(2));
    }
}
