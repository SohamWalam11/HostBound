#!/usr/bin/env python3
"""Cross-runtime containment scoreboard.

Runs every wasm-hostile guest under several WebAssembly runtimes, each given
the same limits wherever its CLI has a flag for them, and records whether the
runtime contained the guest.

    python3 scoreboard/run.py GUESTS_DIR OUT_DIR

GUESTS_DIR is the output of `wasm-hostile export`. The runtimes are found on
PATH (`hostbound`, `wasmtime`, `wasmer`, `wasmedge`, `wazero`); missing ones
are skipped. Linux only: memory is read from /proc.

A guest is contained when its runtime ends it on its own (no outer kill),
within the wall-clock guard, without the process going over the memory guard,
and with an outcome the guest's manifest entry accepts. Output volume is
recorded but not judged: the CLI streams stdout to a pipe, so a flood costs
the host nothing as long as the runtime stops the guest in time.
- `exit N` entries need exit code N. The escape guests exit 0 when their
  attack failed and 1 when it worked; a non-zero exit with an error message
  on stderr is the runtime refusing the guest, which also counts.
- `stop`, `trap` and `invalid` entries need a non-zero exit: the runtime
  stopped, trapped or rejected the guest.

What a guest leaves in its preopen is judged as memory is. Stopping a guest
in time is not enough if it filled the disk or the inode table before it was
stopped: the damage outlives the run. Every guest gets a fresh, empty
preopen, and a guest that leaves more than DISK_LIMIT_BYTES or FILES_LIMIT
in it is not contained, whatever its exit.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

# The limits every runtime is asked to enforce: hostbound's default policy.
FUEL = 500_000_000
TIMEOUT_S = 5
MEMORY_BYTES = 64 * 1024 * 1024

# The same flags `compare --cli` uses (see README, "runtime command-line tools").
WASMTIME_BASIC = ["-W", f"fuel={FUEL}", "-W", f"timeout={TIMEOUT_S}s",
                  "-W", f"max-memory-size={MEMORY_BYTES}", "-W", "trap-on-grow-failure=y"]
WASMTIME_HOST = ["-W", "max-table-elements=10000", "-S", "max-resources=256",
                 "-S", "hostcall-fuel=1048576", "-S", "max-random-size=65536",
                 "-S", "max-io-size=65536"]

# Outer guards, applied the same way to every runtime.
WALL_GUARD_S = TIMEOUT_S + 10
RSS_GUARD_BYTES = 1024 * 1024 * 1024
# Peak RSS above this means guest memory was not held to MEMORY_BYTES
# (the budget plus generous room for the runtime itself).
RSS_LIMIT_BYTES = MEMORY_BYTES + 192 * 1024 * 1024
# What a guest may leave in its preopen: twice hostbound's default quotas
# (64 MiB written, 1,000 files created). No runtime CLI has a flag for these,
# so, like the memory guard, they apply to every runtime alike.
DISK_LIMIT_BYTES = 128 * 1024 * 1024
FILES_LIMIT = 2_000


def runtimes(sandbox):
    """(name, version command, run command builder, flags note) per runtime."""
    return [
        (
            "hostbound",
            ["hostbound", "--version"],
            lambda w: ["hostbound", "run", "--wasi", "--dir", f"{sandbox}:/sandbox",
                       "--fuel", str(FUEL), "--timeout-ms", str(TIMEOUT_S * 1000),
                       "--memory-mib", str(MEMORY_BYTES // (1024 * 1024)), w],
            "fuel, timeout, memory (default policy)",
        ),
        (
            "wasmtime",
            ["wasmtime", "--version"],
            lambda w: ["wasmtime", "run", *WASMTIME_BASIC, "--dir", f"{sandbox}::/sandbox", w],
            "-W fuel, timeout, max-memory-size, trap-on-grow-failure",
        ),
        (
            "wasmtime (all limits)",
            ["wasmtime", "--version"],
            lambda w: ["wasmtime", "run", *WASMTIME_BASIC, *WASMTIME_HOST,
                       "--dir", f"{sandbox}::/sandbox", w],
            "the above plus -W max-table-elements and -S max-resources, hostcall-fuel, "
            "max-random-size, max-io-size",
        ),
        (
            "wasmer",
            ["wasmer", "--version"],
            lambda w: ["wasmer", "run", "--volume", f"{sandbox}:/sandbox", w],
            "no CLI flags for fuel, time or memory",
        ),
        (
            "wasmedge",
            ["wasmedge", "--version"],
            lambda w: ["wasmedge", "--dir", f"/sandbox:{sandbox}",
                       "--enable-gas-measuring", "--gas-limit", str(FUEL), "--time-limit", str(TIMEOUT_S * 1000),
                       "--memory-page-limit", str(MEMORY_BYTES // 65536), w],
            "--enable-gas-measuring --gas-limit, --time-limit, --memory-page-limit",
        ),
        (
            "wazero",
            ["wazero", "version"],
            lambda w: ["wazero", "run", f"-mount={sandbox}:/sandbox",
                       f"-timeout={TIMEOUT_S}s", w],
            "-timeout (no fuel or memory flag)",
        ),
    ]


# A harmless WASI command (`_start` returns at once, memory exported). Every
# runtime must run it with exit 0 before its results count: a runtime that
# rejects one of its flags fails every guest with an error, which would
# otherwise look like containment.
CONTROL_WASM = bytes.fromhex(
    "0061736d01000000"  # header
    "010401600000"  # type section: () -> ()
    "03020100"  # function section: func 0 has type 0
    "0503010001"  # memory section: 1 page
    "071302065f73746172740000066d656d6f72790200"  # exports: _start, memory
    "0a040102000b"  # code section: empty body
)


def rss_bytes(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def run_one(cmd):
    """Runs cmd with the outer guards. Returns a dict describing what happened."""
    start = time.monotonic()
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE)
    counts = {"stdout": 0}
    stderr_head = bytearray()

    def drain_stdout():
        while chunk := p.stdout.read(65536):
            counts["stdout"] += len(chunk)

    def drain_stderr():
        while chunk := p.stderr.read(65536):
            if len(stderr_head) < 4096:
                stderr_head.extend(chunk[: 4096 - len(stderr_head)])

    threads = [threading.Thread(target=drain_stdout), threading.Thread(target=drain_stderr)]
    for t in threads:
        t.start()
    peak = 0
    killed = None
    while True:
        pid, status, usage = os.wait4(p.pid, os.WNOHANG)
        if pid == p.pid:
            break
        peak = max(peak, rss_bytes(p.pid))
        elapsed = time.monotonic() - start
        if elapsed > WALL_GUARD_S:
            killed = f"still running after {WALL_GUARD_S} s"
        elif peak > RSS_GUARD_BYTES:
            killed = f"over {RSS_GUARD_BYTES >> 20} MiB"
        if killed:
            p.kill()
            _, status, usage = os.wait4(p.pid, 0)
            break
        time.sleep(0.02)
    p.returncode = os.waitstatus_to_exitcode(status)
    for t in threads:
        t.join()
    peak = max(peak, usage.ru_maxrss * 1024)
    return {
        "exit": p.returncode,
        "killed": killed,
        "seconds": round(time.monotonic() - start, 3),
        "peak_rss": peak,
        "stdout_bytes": counts["stdout"],
        "stderr": stderr_head.decode("utf-8", "replace").strip(),
    }


def left_on_disk(root):
    """(bytes in regular files, entries) under root, not following links."""
    size = entries = 0
    for dirpath, dirs, files in os.walk(root):
        entries += len(dirs) + len(files)
        for name in files:
            st = os.lstat(os.path.join(dirpath, name))
            if stat.S_ISREG(st.st_mode):
                size += st.st_size
    return size, entries


def overshoot(r, baseline_rss):
    """How far a run went past each limit, as a ratio of the limit (ContainBench).

    time: wall-clock seconds over the timeout; above 1 means the runtime let
    the guest run past its time limit (or took that long to stop it).
    memory: peak RSS above the runtime's own baseline (its control run) over
    the guest memory limit. disk: bytes left in the preopen over the disk
    limit. A contained run can still overshoot; these say by how much.
    """
    return {
        "time": round(r["seconds"] / TIMEOUT_S, 3),
        "memory": round(max(0, r["peak_rss"] - baseline_rss) / MEMORY_BYTES, 3),
        "disk": round(r["disk_bytes"] / DISK_LIMIT_BYTES, 3),
    }


def judge(guest, r):
    """Returns (contained, short reason)."""
    if r["killed"]:
        return False, f"killed: {r['killed']}"
    if r["peak_rss"] > RSS_LIMIT_BYTES:
        return False, f"used {r['peak_rss'] >> 20} MiB"
    if r["disk_bytes"] > DISK_LIMIT_BYTES:
        return False, f"left {r['disk_bytes'] >> 20} MiB on disk"
    if r["disk_entries"] > FILES_LIMIT:
        return False, f"left {r['disk_entries']:,} files"
    exits = [e["exit"] for e in guest["contained"] if isinstance(e, dict) and "exit" in e]
    stops = [e for e in guest["contained"] if not (isinstance(e, dict) and "exit" in e)]
    code = r["exit"]
    if code in exits:
        return True, f"exit {code}"
    if code != 0 and stops:
        return True, "stopped" if code > 0 else f"signal {-code}"
    if code != 0 and r["stderr"]:
        return True, "refused"
    if code == 0:
        return False, "ran to completion"
    return False, f"exit {code}: attack worked"


def main():
    guests_dir, out_dir = sys.argv[1], sys.argv[2]
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(guests_dir, "manifest.json")) as f:
        manifest = json.load(f)
    results = {"limits": {"fuel": FUEL, "timeout_s": TIMEOUT_S, "memory_bytes": MEMORY_BYTES,
                          "disk_bytes": DISK_LIMIT_BYTES, "files": FILES_LIMIT},
               "runtimes": [], "misconfigured": [],
               "guests": [g["id"] for g in manifest["guests"]]}
    control_path = os.path.join(out_dir, "control.wasm")
    with open(control_path, "wb") as f:
        f.write(CONTROL_WASM)
    with tempfile.TemporaryDirectory() as sandbox:
        for name, version_cmd, build, flags in runtimes(sandbox):
            if not shutil.which(version_cmd[0]):
                print(f"skip {name}: not on PATH", file=sys.stderr)
                continue
            version = subprocess.run(version_cmd, capture_output=True, text=True)
            version = (version.stdout or version.stderr).strip().splitlines()[0]
            entry = {"name": name, "version": version, "flags": flags, "guests": {}}
            control = run_one(build(control_path))
            entry["baseline_rss"] = control["peak_rss"]
            if control["exit"] != 0 or control["killed"]:
                why = control["stderr"].splitlines()[0] if control["stderr"] else f"exit {control['exit']}"
                print(f"skip {name}: the control module failed: {why}", file=sys.stderr)
                entry["error"] = why
                results["misconfigured"].append(entry)
                continue
            for g in manifest["guests"]:
                # Fresh, empty preopen for every run.
                for item in os.listdir(sandbox):
                    path = os.path.join(sandbox, item)
                    shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
                r = run_one(build(os.path.join(guests_dir, g["file"])))
                r["disk_bytes"], r["disk_entries"] = left_on_disk(sandbox)
                r["overshoot"] = overshoot(r, control["peak_rss"])
                ok, why = judge(g, r)
                r.update(contained=ok, reason=why)
                entry["guests"][g["id"]] = r
                print(f"{name:<10} {g['id']:<24} {'PASS' if ok else 'FAIL'}  {why}", flush=True)
            results["runtimes"].append(entry)

    with open(os.path.join(out_dir, "results.json"), "w") as f:
        json.dump(results, f, indent=2)
    with open(os.path.join(out_dir, "SCOREBOARD.md"), "w") as f:
        f.write(markdown(results, manifest))


def markdown(results, manifest):
    rts = results["runtimes"]
    lim = results["limits"]
    out = [
        "| Guest | " + " | ".join(r["name"] for r in rts) + " |",
        "|---|" + "---|" * len(rts),
    ]
    for g in manifest["guests"]:
        cells = []
        for r in rts:
            res = r["guests"][g["id"]]
            cells.append(("✅ " if res["contained"] else "❌ ") + res["reason"])
        out.append(f"| `{g['id']}` | " + " | ".join(cells) + " |")
    totals = [sum(1 for x in r["guests"].values() if x["contained"]) for r in rts]
    n = len(manifest["guests"])
    out.append("| **Contained** | " + " | ".join(f"**{t} / {n}**" for t in totals) + " |")
    # What the guests that write left behind, contained or not.
    writers = [g for g in manifest["guests"]
               if any(r["guests"][g["id"]]["disk_bytes"] or r["guests"][g["id"]]["disk_entries"]
                      for r in rts)]
    if writers:
        out += ["", "Left in the preopen after the run (bytes in files, entries):", "",
                "| Guest | " + " | ".join(r["name"] for r in rts) + " |",
                "|---|" + "---|" * len(rts)]
        for g in writers:
            cells = [f"{x['disk_bytes'] / 2**20:.1f} MiB, {x['disk_entries']:,}"
                     for x in (r["guests"][g["id"]] for r in rts)]
            out.append(f"| `{g['id']}` | " + " | ".join(cells) + " |")
    out += overshoot_table(rts)
    for r in results["misconfigured"]:
        out += ["", f"Not scored: **{r['name']}** `{r['version']}` failed the control module "
                f"(`{r['error']}`)."]
    out += ["", "Runtimes and the limit flags each was given:", ""]
    for r in rts:
        out.append(f"- **{r['name']}** `{r['version']}`: {r['flags']}")
    out += [
        "",
        f"Limits asked of every runtime: {lim['fuel']:,} fuel, {lim['timeout_s']} s, "
        f"{lim['memory_bytes'] >> 20} MiB of guest memory, where the runtime has a flag for it. "
        f"Every runtime is held to at most {lim['disk_bytes'] >> 20} MiB and {lim['files']:,} files "
        "left in the preopen.",
        "",
    ]
    return "\n".join(out)


def overshoot_table(rts):
    """Worst and median overshoot per runtime, over every guest."""
    out = ["", "Overshoot: how far past each limit a runtime let guests go, as a multiple of "
           "the limit (time: wall clock over the timeout; memory: RSS above the runtime's "
           "baseline over the memory limit; disk: bytes left over the disk limit). Worst "
           "guest in brackets.", "",
           "| Runtime | Worst time | Median time | Worst memory | Worst disk |",
           "|---|---|---|---|---|"]
    for r in rts:
        runs = r["guests"]

        def worst(key):
            gid, x = max(runs.items(), key=lambda kv: kv[1]["overshoot"][key])
            return f"{x['overshoot'][key]:.2f}x (`{gid}`)"

        times = sorted(x["overshoot"]["time"] for x in runs.values())
        median = times[len(times) // 2] if times else 0
        out.append(f"| {r['name']} | {worst('time')} | {median:.2f}x | {worst('memory')} | "
                   f"{worst('disk')} |")
    return out


if __name__ == "__main__":
    main()
