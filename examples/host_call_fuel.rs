//! How much time does one unit of fuel buy, for guest code and for host calls?
//!
//! Each case loops forever on one kind of work and runs to the same fuel
//! limit. The table shows nanoseconds per unit of fuel and the ratio to a
//! plain arithmetic loop. Bulk memory operations are charged per byte, so
//! they stay close to guest code. Host calls cost only the few instructions
//! that make the call, so with `host_call_fuel` at 0 a call can be thousands
//! of times more expensive per unit of fuel. Only the timeout bounds them.
//!
//! ```text
//! cargo run --release --example host_call_fuel -- [host_call_fuel] [fuel]
//! ```
//!
//! Each case stops at the fuel limit or at a 20 s timeout.

#![allow(clippy::field_reassign_with_default)]

use std::time::Instant;

use hostbound::{Policy, Preopen, Sandbox};

const IMPORTS: &str = r#"
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "random_get" (func $rand (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "clock_time_get" (func $now (param i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_get"
    (func $stat (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 16)
  (data (i32.const 60000) ".")
  ;; an iovec of one byte at 50000; 128 clock subscriptions of timeout 0 at 0
  (func $setup (local $i i32)
    (i32.store (i32.const 50000) (i32.const 50016))
    (i32.store (i32.const 50004) (i32.const 1))
    (loop $f
      (i32.store (i32.add (i32.mul (local.get $i) (i32.const 48)) (i32.const 16)) (i32.const 1))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $f (i32.lt_u (local.get $i) (i32.const 128)))))"#;

const CASES: &[(&str, &str)] = &[
    (
        "arithmetic",
        "(local.set $x (i64.add (i64.mul (local.get $x) (i64.const 3)) (i64.const 1)))",
    ),
    (
        "memory.fill 64 KiB",
        "(memory.fill (i32.const 0) (i32.const 1) (i32.const 65536))",
    ),
    (
        "memory.copy 64 KiB",
        "(memory.copy (i32.const 0) (i32.const 65536) (i32.const 65536))",
    ),
    (
        "clock_time_get",
        "(drop (call $now (i32.const 1) (i64.const 1) (i32.const 128)))",
    ),
    (
        "random_get 16 B",
        "(drop (call $rand (i32.const 256) (i32.const 16)))",
    ),
    (
        "fd_write 1 B",
        "(drop (call $write (i32.const 1) (i32.const 50000) (i32.const 1) (i32.const 50008)))",
    ),
    (
        "poll_oneoff x128",
        "(drop (call $poll (i32.const 0) (i32.const 8192) (i32.const 128) (i32.const 16384)))",
    ),
    (
        "path_filestat_get",
        "(drop (call $stat (i32.const 3) (i32.const 0) (i32.const 60000) (i32.const 1) (i32.const 256)))",
    ),
];

fn main() {
    let mut args = std::env::args().skip(1);
    let host_call_fuel: u64 = args
        .next()
        .map_or(0, |a| a.parse().expect("host_call_fuel"));
    let fuel: u64 = args.next().map_or(20_000_000, |a| a.parse().expect("fuel"));
    let dir = tempfile_dir();

    println!("host_call_fuel = {host_call_fuel}, fuel = {fuel}");
    println!(
        "{:20} {:>10} {:>12} {:>10} {:>10}",
        "case", "ms", "fuel used", "ns/fuel", "x arith"
    );
    let mut baseline = None;
    for (name, body) in CASES {
        let wat = format!(
            "(module {IMPORTS} (func (export \"_start\") (local $x i64) (call $setup) (loop $l {body} (br $l))))"
        );
        let mut p = Policy::default();
        p.fuel = fuel;
        p.timeout_ms = 20_000;
        p.host_call_fuel = host_call_fuel;
        p.stdout_limit_bytes = 1 << 30;
        p.enable_wasi().preopens = vec![Preopen {
            host_path: dir.clone(),
            guest_path: "/s".into(),
            read_only: false,
        }];
        let sandbox: Sandbox = Sandbox::new(p).expect("policy");
        let m = sandbox.compile(wat.as_bytes()).expect("compile");
        let start = Instant::now();
        let r = sandbox.run(&m, "_start", b"", ()).expect("run");
        let elapsed = start.elapsed();
        let ns = elapsed.as_nanos() as f64 / r.fuel_consumed.max(1) as f64;
        let base = *baseline.get_or_insert(ns);
        println!(
            "{name:20} {:>10.0} {:>12} {ns:>10.2} {:>10.0}   {:?}",
            elapsed.as_secs_f64() * 1e3,
            r.fuel_consumed,
            ns / base,
            r.outcome
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn tempfile_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("hostbound-host-call-fuel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch directory");
    dir
}
