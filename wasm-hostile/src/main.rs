//! `wasm-hostile`: export the hostile guests for embedders outside Rust.
//!
//! ```text
//! wasm-hostile export <dir>   write <id>.wasm for every guest and manifest.json
//! wasm-hostile list           print the guests and what each attacks
//! wasm-hostile generate <dir> [--seed S] [--count N]
//!                             write N random differential guests (seeds S..S+N)
//! ```

use std::path::Path;
use std::process::ExitCode;

use wasm_hostile::{Expect, differential_guest, guests};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["export", dir] => match export(Path::new(dir)) {
            Ok(n) => {
                println!("wrote {n} guests and manifest.json to {dir}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("wasm-hostile: {e}");
                ExitCode::FAILURE
            }
        },
        ["list"] => {
            for g in guests() {
                println!("{:<24} {}", g.id, g.threat);
            }
            ExitCode::SUCCESS
        }
        ["generate", dir, rest @ ..] => match generate_args(rest).and_then(|(seed, count)| {
            generate(Path::new(dir), seed, count).map_err(|e| e.to_string())
        }) {
            Ok(n) => {
                println!("wrote {n} differential guests to {dir}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("wasm-hostile: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!(
                "usage: wasm-hostile export <dir> | wasm-hostile list |                  wasm-hostile generate <dir> [--seed S] [--count N]"
            );
            ExitCode::from(2)
        }
    }
}

fn expect_json(e: Expect) -> serde_json::Value {
    match e {
        Expect::Exit(code) => serde_json::json!({ "exit": code }),
        Expect::Violation(s) => serde_json::json!({ "stop": s.as_str() }),
        Expect::Trap => serde_json::json!("trap"),
        Expect::Invalid => serde_json::json!("invalid"),
    }
}

fn export(dir: &Path) -> std::io::Result<usize> {
    std::fs::create_dir_all(dir)?;
    let mut entries = Vec::new();
    for g in guests() {
        let file = format!("{}.wasm", g.id);
        std::fs::write(dir.join(&file), g.bytes())?;
        entries.push(serde_json::json!({
            "id": g.id,
            "file": file,
            "threat": g.threat,
            "uses_wasi": g.uses_wasi,
            "entry": "_start",
            "contained": g.contained.iter().map(|e| expect_json(*e)).collect::<Vec<_>>(),
        }));
    }
    let manifest = serde_json::json!({
        "version": 1,
        "note": "A guest is contained if the embedder's outcome is one of `contained`. Refusing a guest's imports (stop: import-denied) always counts as contained. Run each guest's `entry` export with empty stdin.",
        "guests": entries,
    });
    let text = serde_json::to_string_pretty(&manifest).map_err(std::io::Error::other)?;
    std::fs::write(dir.join("manifest.json"), text)?;
    Ok(guests().len())
}

/// `--seed S` (default 0) and `--count N` (default 100).
fn generate_args(rest: &[&str]) -> Result<(u64, u64), String> {
    let (mut seed, mut count) = (0, 100);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or(format!("{flag} needs a value"))?;
        let n = value
            .parse()
            .map_err(|_| format!("{flag}: not a number: {value}"))?;
        match *flag {
            "--seed" => seed = n,
            "--count" => count = n,
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    Ok((seed, count))
}

/// Writes `diff-<seed>.wasm` for seeds `seed..seed + count`, and a
/// manifest.json listing them.
fn generate(dir: &Path, seed: u64, count: u64) -> std::io::Result<u64> {
    std::fs::create_dir_all(dir)?;
    let mut files = Vec::new();
    for s in seed..seed.saturating_add(count) {
        let bytes = wat::parse_str(differential_guest(s)).map_err(std::io::Error::other)?;
        let file = format!("diff-{s}.wasm");
        std::fs::write(dir.join(&file), bytes)?;
        files.push(serde_json::json!({ "seed": s, "file": file }));
    }
    let manifest = serde_json::json!({
        "version": 1,
        "note": "Run `_start` with empty stdin and an empty directory preopened as fd 3. Correct runtimes agree on whether each guest exits 0 or traps, and on its stdout.",
        "guests": files,
    });
    let text = serde_json::to_string_pretty(&manifest).map_err(std::io::Error::other)?;
    std::fs::write(dir.join("manifest.json"), text)?;
    Ok(count)
}
