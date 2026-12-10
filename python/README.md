# hostbound for Python

Run untrusted WebAssembly with hard limits on fuel, time and memory. These are Python bindings for the
[hostbound](https://crates.io/crates/hostbound) Rust crate.

Use it to run code you did not write: plugins, user scripts, or code an AI agent generated and compiled
to WebAssembly. Each run is stopped and reported if it uses too much CPU, takes too long or uses too much
memory. By default the guest gets stdio only: no files, no network, no environment variables.

```sh
pip install hostbound
```

## Run a module

```python
import hostbound

r = hostbound.run(
    open("tool.wasm", "rb").read(),   # .wasm bytes, or WebAssembly text as a str
    stdin=b"input",
    args=["--flag"],
    fuel=50_000_000,                  # about one unit per Wasm instruction
    timeout_ms=2_000,
    memory_mib=32,
)
print(r.status, r.exit_code)          # "exited" 0, or "stopped" / "trapped"
print(r.stdout.decode(), r.detail)
print(r.fuel_consumed, r.peak_memory_bytes, r.elapsed_ms)
```

A guest that breaks a limit does not raise. Its result has `status == "stopped"`, and `detail` says which
limit it broke. `run` raises `ValueError` for an invalid module or policy, or for imports the policy does
not grant. It releases the GIL while the guest runs.

Core modules (WASI preview 1) and WASI 0.2 components are both accepted.

## Policies

For directories, environment variables or other limits, pass a full policy as TOML:

```python
policy = hostbound.default_policy()    # strict profile with WASI stdio, as TOML
r = hostbound.run(wasm, policy=policy)
```

## See what a module asks for

```python
info = hostbound.inspect(wasm)
info["capabilities"]   # e.g. ["stdio", "filesystem"]
info["imports"]        # [("stdio", "wasi_snapshot_preview1::fd_write"), ...]
info["notes"]          # what you still need to decide, such as which directory to preopen
info["policy"]         # the least-privilege policy, as TOML
```

`inspect` reads the module's imports and runs nothing.
