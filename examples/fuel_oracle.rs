//! Differential fuel oracle: does a unit of fuel cost the same time under
//! Cranelift as under Winch?
//!
//! Fuel is meant to bound a guest's CPU time. GHSA-pv4f-cfmc-gph7 showed that
//! an optimization (Cranelift's loop-invariant code motion) could break that:
//! time grew faster than the fuel charged. Winch, Wasmtime's baseline
//! compiler, has no mid-end optimizations, so it serves as the reference.
//! This program generates loop guests built around loop-invariant work (what
//! LICM and GVN move), runs each to the same fuel limit under both compilers
//! and reports:
//!
//! - a different outcome, or different fuel used, between the two;
//! - Cranelift taking more than `RATIO` times as long per unit of fuel as
//!   Winch. Cranelift should be faster per unit of fuel, never slower.
//!
//! A flagged case is re-run three times and counts only if it repeats.
//!
//! ```text
//! cargo run --release --features winch --example fuel_oracle -- [cases] [seed] [out-dir]
//! ```
//!
//! Exits with 1 when a case is confirmed, and writes it to `out-dir` (WAT).

use std::time::Duration;

use hostbound::{Compiler, Outcome, Policy, Sandbox};

/// Fuel for each run: enough for tens of milliseconds of guest code.
const FUEL: u64 = 20_000_000;
/// How much slower per unit of fuel Cranelift may be before a case is flagged.
const RATIO: f64 = 3.0;
/// Runs shorter than this are too noisy to compare.
const MIN_ELAPSED: Duration = Duration::from_millis(5);

/// xorshift64*: a small, seeded generator, so a case can be regenerated.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// An i64 expression over `$k` that does not change inside the inner loop.
fn invariant(rng: &mut Rng, depth: u32) -> String {
    if depth == 0 || rng.below(4) == 0 {
        return match rng.below(3) {
            0 => "(local.get $k)".to_owned(),
            1 => format!("(i64.const {})", rng.next() >> rng.below(64)),
            // A load from an address that depends only on $k.
            _ => "(i64.load (i32.and (i32.wrap_i64 (local.get $k)) (i32.const 0xfff8)))".to_owned(),
        };
    }
    let a = invariant(rng, depth - 1);
    let b = invariant(rng, depth - 1);
    match rng.below(10) {
        0 => format!("(i64.mul {a} {b})"),
        // `or 1` keeps the divisor non-zero: no trap.
        1 => format!("(i64.div_u {a} (i64.or {b} (i64.const 1)))"),
        2 => format!("(i64.rem_u {a} (i64.or {b} (i64.const 1)))"),
        3 => format!("(i64.rotl {a} {b})"),
        4 => format!("(i64.xor {a} (i64.popcnt {b}))"),
        5 => format!("(i64.add {a} (i64.clz {b}))"),
        6 => format!("(i64.shr_u {a} {b})"),
        7 => format!("(i64.trunc_sat_f64_u (f64.sqrt (f64.convert_i64_u {a})))"),
        8 => format!("(select {a} {b} (i64.lt_u {a} {b}))"),
        _ => format!("(i64.sub {a} {b})"),
    }
}

/// A guest that loops forever: an inner loop of `trips` iterations over
/// loop-invariant work, and an outer loop that changes the invariant.
fn guest(rng: &mut Rng) -> String {
    let depth = 1 + rng.below(4) as u32;
    let expr = invariant(rng, depth);
    // Sometimes a store in the loop, which limits what may be hoisted.
    let store = if rng.below(3) == 0 {
        "(i64.store (i32.and (local.get $i) (i32.const 0xfff8)) (local.get $x))"
    } else {
        ""
    };
    // Trip counts from 1 to 2^16, or a full 2^32 wrap as in the advisory.
    let trips = if rng.below(4) == 0 {
        "(local.get $i)".to_owned()
    } else {
        format!(
            "(i32.lt_u (local.get $i) (i32.const {}))",
            1 + rng.below(1 << 16)
        )
    };
    format!(
        r#"(module
  (memory 1)
  (func (export "_start") (local $i i32) (local $x i64) (local $k i64)
    (local.set $k (i64.const {k}))
    (loop $outer
      (local.set $i (i32.const 0))
      (loop $inner
        (local.set $x (i64.add (local.get $x) {expr}))
        {store}
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $inner {trips}))
      (local.set $k (i64.add (local.get $k) (local.get $x)))
      (br $outer))))"#,
        k = rng.next() >> 1,
    )
}

struct Run {
    outcome: String,
    fuel: u64,
    elapsed: Duration,
}

impl Run {
    fn ns_per_fuel(&self) -> f64 {
        self.elapsed.as_nanos() as f64 / self.fuel.max(1) as f64
    }
}

fn run(sandbox: &Sandbox, wat: &str) -> Run {
    let m = sandbox
        .compile(wat.as_bytes())
        .expect("generated guests are valid");
    let r = sandbox.run(&m, "_start", b"", ()).expect("run");
    let outcome = match &r.outcome {
        Outcome::Exited(c) => format!("exited {c}"),
        Outcome::Violation(v) => format!("stopped: {:?}", v.kind()),
        Outcome::Trap(t) => format!("trapped: {t}"),
    };
    Run {
        outcome,
        fuel: r.fuel_consumed,
        elapsed: r.elapsed,
    }
}

fn sandbox(compiler: Compiler) -> Sandbox {
    Sandbox::new(Policy {
        fuel: FUEL,
        timeout_ms: 30_000,
        compiler,
        ..Policy::default()
    })
    .expect("policy")
}

fn main() {
    let mut args = std::env::args().skip(1);
    let cases: u64 = args.next().map_or(100, |a| a.parse().expect("cases"));
    let seed: u64 = args.next().map_or(1, |a| a.parse().expect("seed"));
    let out = args.next();

    let cranelift = sandbox(Compiler::Cranelift);
    let winch = sandbox(Compiler::Winch);
    let mut rng = Rng(seed | 1);
    let mut worst = (0.0_f64, 0);
    let mut confirmed = 0;
    for case in 0..cases {
        let wat = guest(&mut rng);
        let (c, w) = (run(&cranelift, &wat), run(&winch, &wat));
        let mut problems = Vec::new();
        if c.outcome != w.outcome || c.fuel != w.fuel {
            problems.push(format!(
                "Cranelift {} after {} fuel, Winch {} after {} fuel",
                c.outcome, c.fuel, w.outcome, w.fuel
            ));
        }
        let ratio = c.ns_per_fuel() / w.ns_per_fuel();
        if ratio > worst.0 {
            worst = (ratio, case);
        }
        if ratio > RATIO && c.elapsed >= MIN_ELAPSED {
            // Timing is noisy: keep the case only if it repeats.
            let best = (0..3)
                .map(|_| run(&cranelift, &wat).ns_per_fuel() / run(&winch, &wat).ns_per_fuel())
                .fold(f64::INFINITY, f64::min);
            if best > RATIO {
                problems.push(format!(
                    "Cranelift takes {best:.1}x Winch's time per unit of fuel"
                ));
            }
        }
        if !problems.is_empty() {
            confirmed += 1;
            println!("case {case} (seed {seed}): {}", problems.join("; "));
            if let Some(dir) = &out {
                std::fs::create_dir_all(dir).expect("out dir");
                std::fs::write(format!("{dir}/case-{seed}-{case}.wat"), &wat).expect("write");
            }
        }
    }
    println!(
        "{cases} cases, seed {seed}: {confirmed} confirmed; highest first-run Cranelift/Winch time per fuel {:.2}x (case {}, not repeated unless listed above)",
        worst.0, worst.1
    );
    std::process::exit(i32::from(confirmed > 0));
}
