//! The sandbox protects the host, not the guest from itself: a buffer
//! overflow inside linear memory still works, so a guest's *output* is only
//! as trustworthy as its own memory safety. This test shows it, and shows
//! `infer` warning about it.

use hostbound::{Outcome, Policy, Sandbox, infer};

/// What a C function like this compiles to:
///
/// ```c
/// struct { char name[8]; int is_admin; } s = {0};
/// read(0, s.name, 64);             // bug: reads up to 64 bytes into 8
/// puts(s.is_admin ? "admin" : "user");
/// ```
///
/// `name` is at 100 and `is_admin` right after it at 108, as a compiler lays
/// them out. Wasm has no canary between them and no guard page around them.
const C_LIKE: &str = r#"(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $__stack_pointer (mut i32) (i32.const 65536))
  (data (i32.const 200) "admin\n")
  (data (i32.const 208) "user\n")
  (func (export "_start")
    ;; iovec at 0: buf = &name (100), len = 64 (the bug)
    (i32.store (i32.const 0) (i32.const 100))
    (i32.store (i32.const 4) (i32.const 64))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (if (i32.load (i32.const 108))
      (then (i32.store (i32.const 16) (i32.const 200)) (i32.store (i32.const 20) (i32.const 6)))
      (else (i32.store (i32.const 16) (i32.const 208)) (i32.store (i32.const 20) (i32.const 5))))
    (drop (call $write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24)))))"#;

fn run(stdin: &[u8]) -> (Outcome, Vec<u8>, u64) {
    let mut p = Policy::default();
    p.enable_wasi();
    let sb: Sandbox = Sandbox::new(p).unwrap();
    let m = sb.compile(C_LIKE.as_bytes()).unwrap();
    let r = sb.run(&m, "_start", stdin, ()).unwrap();
    (r.outcome, r.stdout, r.peak_budget_bytes)
}

#[test]
fn an_overflow_inside_the_guest_forges_its_output_while_the_sandbox_holds() {
    let (outcome, out, _) = run(b"alice");
    assert!(matches!(outcome, Outcome::Exited(0)));
    assert_eq!(out, b"user\n");

    // 8 bytes of name, then 4 more that land on `is_admin`.
    let (outcome, out, peak) = run(b"mallory!\x01\x00\x00\x00");
    assert!(
        matches!(outcome, Outcome::Exited(0)),
        "a normal exit: no trap, no violation"
    );
    assert_eq!(out, b"admin\n", "the guest's answer is forged");
    assert!(
        peak <= 65_536,
        "and nothing outside its one page was touched"
    );
}

#[test]
fn infer_warns_that_such_a_guest_s_output_is_untrusted() {
    let caps = infer::capabilities(&wat::parse_str(C_LIKE).unwrap()).unwrap();
    assert!(caps.integrity.linear_memory_stack && caps.integrity.exports_memory);
    assert!(
        caps.notes()
            .iter()
            .any(|n| n.contains("treat its output as untrusted"))
    );
}
