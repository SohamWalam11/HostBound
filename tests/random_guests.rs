//! Randomized test: `wasm-smith` generates valid modules, run under random
//! small policies. Whatever the guest does, the host must not panic, every
//! result must be classified, and the memory budget and timeout must hold.
//!
//! Seeds are fixed so failures reproduce. Raise `HOSTBOUND_RANDOM_CASES` for a
//! longer run.

use std::time::Duration;

use arbitrary::Unstructured;
use hostbound::wasmtime::ExternType;
use hostbound::{Error, Outcome, Policy, Sandbox};

/// Deterministic bytes for case `i` (SplitMix64).
fn bytes(i: u64, len: usize) -> Vec<u8> {
    let mut state = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (0..len)
        .map(|_| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u8
        })
        .collect()
}

fn module(u: &mut Unstructured) -> Option<Vec<u8>> {
    let mut config = wasm_smith::Config {
        max_imports: 0,
        min_funcs: 1,
        max_funcs: 20,
        export_everything: true,
        max_memories: 1,
        max_tables: 2,
        // Feature sets hostbound does not enable.
        threads_enabled: false,
        gc_enabled: false,
        exceptions_enabled: false,
        ..wasm_smith::Config::default()
    };
    config.memory64_enabled = false;
    wasm_smith::Module::new(config, u)
        .ok()
        .map(|m| m.to_bytes())
}

#[test]
fn random_guests_never_escape_their_limits() {
    let cases: u64 = std::env::var("HOSTBOUND_RANDOM_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    let mut ran = 0;
    for i in 0..cases {
        let data = bytes(i, 4096);
        let mut u = Unstructured::new(&data);
        let Some(wasm) = module(&mut u) else { continue };
        let policy = Policy {
            fuel: 10_000 + u64::from(data[0]) * 10_000,
            timeout_ms: 200,
            memory_budget_bytes: (1 + u64::from(data[1] % 64)) * 65536,
            max_table_elements: 1 + u64::from(data[2]) * 40,
            ..Policy::default()
        };
        let budget = policy.memory_budget_bytes;
        let sandbox: Sandbox = Sandbox::new(policy).unwrap();
        let guest = match sandbox.compile(&wasm) {
            Ok(g) => g,
            // wasm-smith may use features hostbound's engine does not enable.
            Err(Error::InvalidModule(_)) => continue,
            Err(e) => panic!("case {i}: unexpected compile error {e}"),
        };
        // Call the first exported `() -> ()` function, if any; instantiation
        // (and any start function) runs either way.
        let entry = guest
            .module()
            .exports()
            .find(|e| matches!(e.ty(), ExternType::Func(f) if f.params().len() == 0 && f.results().len() == 0))
            .map(|e| e.name().to_owned())
            .unwrap_or_else(|| "<none>".into());
        match sandbox.run(&guest, &entry, b"", ()) {
            Ok(r) => {
                ran += 1;
                assert!(
                    r.peak_budget_bytes <= budget,
                    "case {i}: {} > {budget}",
                    r.peak_budget_bytes
                );
                assert!(
                    r.elapsed < Duration::from_millis(200 + 800),
                    "case {i}: {:?}",
                    r.elapsed
                );
                if let Outcome::Trap(msg) = &r.outcome {
                    assert!(!msg.is_empty());
                }
            }
            Err(Error::Entry(_)) => {}
            Err(e) => panic!("case {i}: run failed to start: {e}"),
        }
    }
    assert!(
        ran > 0,
        "no generated module ran; check the generator config"
    );
}
