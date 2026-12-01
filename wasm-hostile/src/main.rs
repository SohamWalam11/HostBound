//! `wasm-hostile`: export the hostile guests for embedders outside Rust.
//!
//! ```text
//! wasm-hostile export <dir>   write <id>.wasm for every guest and manifest.json
//! wasm-hostile list           print the guests and what each attacks
//! ```

use std::path::Path;
use std::process::ExitCode;

use wasm_hostile::{Expect, guests};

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
        _ => {
            eprintln!("usage: wasm-hostile export <dir> | wasm-hostile list");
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
