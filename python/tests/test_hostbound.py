import hostbound
import pytest

ECHO = """(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 100))
    (i32.store (i32.const 4) (i32.const 64))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store (i32.const 4) (i32.load (i32.const 8)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $exit (i32.const 3))))"""

SPIN = '(module (func (export "_start") (loop (br 0))))'


def test_run_passes_stdio_and_exit_code():
    r = hostbound.run(ECHO, stdin=b"hello")
    assert r.status == "exited"
    assert r.exit_code == 3
    assert r.stdout == b"hello"
    assert not r.ok
    assert r.fuel_consumed > 0


def test_fuel_limit_stops_a_loop():
    r = hostbound.run(SPIN, fuel=100_000)
    assert r.status == "stopped"
    assert r.exit_code is None
    assert "fuel" in r.detail


def test_repr_uses_python_syntax():
    exited = repr(hostbound.run(ECHO, stdin=b"hello"))
    assert exited.startswith("RunResult(status='exited', exit_code=3, ")
    stopped = repr(hostbound.run(SPIN, fuel=100_000))
    assert stopped.startswith("RunResult(status='stopped', exit_code=None, ")


def test_timeout_stops_a_loop():
    r = hostbound.run(SPIN, fuel=2**63, timeout_ms=200)
    assert r.status == "stopped"
    assert r.elapsed_ms < 5_000


def test_accepts_wasm_bytes():
    wasm = b"\0asm\x01\0\0\0"  # empty module: no _start
    with pytest.raises(ValueError):
        hostbound.run(wasm)


def test_denied_import_raises():
    with pytest.raises(ValueError, match="denied|not granted"):
        hostbound.run('(module (import "env" "f" (func)) (func (export "_start")))')


def test_inspect_infers_a_policy():
    info = hostbound.inspect(ECHO)
    assert info["component"] is False
    assert "stdio" in info["capabilities"]
    assert "[wasi]" in info["policy"]


def test_default_policy_round_trips():
    text = hostbound.default_policy()
    r = hostbound.run(ECHO, policy=text, stdin=b"x")
    assert r.stdout == b"x"


def test_bad_policy_raises():
    with pytest.raises(ValueError):
        hostbound.run(ECHO, policy="fuel = -1")
