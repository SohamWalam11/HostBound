#!/usr/bin/env python3
"""Differential testing of WebAssembly runtimes.

Runs every guest from `wasm-hostile generate` under each runtime found on
PATH and compares what they did. Each guest is deterministic and stays inside
limits every runtime is given, so correct runtimes agree on

- the outcome: the guest exits 0, or it traps (any other non-zero exit), and
- stdout, byte for byte.

A guest on which the runtimes disagree points at a bug in at least one of
them: a bounds check, a growth limit, a trap condition or a WASI call that
behaves differently.

    python3 scoreboard/differential.py GUESTS_DIR OUT_DIR

Writes OUT_DIR/differential.json and OUT_DIR/DIFFERENTIAL.md, and exits 1 if
any guest found a disagreement. Works on Linux, macOS and Windows.

The runtimes are run with their default limits plus one preopened, empty
directory (fd 3). Fuel, timeouts and the like are left off: they would only
add outcomes to compare that are policy rather than semantics.
`trap-on-grow-failure` is left off too: a failed `memory.grow` must return -1.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

TIMEOUT_S = 20

# WasmEdge logs errors to stdout, after whatever the guest wrote.
RUNTIME_LOG = re.compile(r"\[\d{4}-\d\d-\d\d [\d:.]+\] \[\w+\][^\n]*\n?")


def runtimes():
    """(name, version command, run command builder). `d` is the preopen,
    relative to the working directory (a Windows drive letter's colon would
    clash with the CLIs' `host:guest` syntax)."""
    return [
        ("hostbound", ["hostbound", "--version"],
         lambda d, w: ["hostbound", "run", "--wasi", "--dir", f"{d}:/sandbox", w]),
        ("wasmtime", ["wasmtime", "--version"],
         lambda d, w: ["wasmtime", "run", "--dir", f"{d}::/sandbox", w]),
        ("wasmer", ["wasmer", "--version"],
         lambda d, w: ["wasmer", "run", "--volume", f"{d}:/sandbox", w]),
        ("wasmedge", ["wasmedge", "--version"],
         lambda d, w: ["wasmedge", "--dir", f"/sandbox:{d}", w]),
        ("wazero", ["wazero", "version"],
         lambda d, w: ["wazero", "run", f"-mount={d}:/sandbox", w]),
    ]


def run_one(cmd, cwd):
    try:
        p = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {"outcome": "timeout", "stdout": "", "stderr": ""}
    return {
        "outcome": "exit 0" if p.returncode == 0 else "trap",
        "exit": p.returncode,
        "stdout": RUNTIME_LOG.sub("", p.stdout.decode("utf-8", "replace")),
        "stderr": p.stderr.decode("utf-8", "replace").strip()[:500],
    }


def main():
    guests_dir, out_dir = (os.path.abspath(a) for a in sys.argv[1:3])
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(guests_dir, "manifest.json")) as f:
        guests = json.load(f)["guests"]

    found = []
    for name, version_cmd, build in runtimes():
        if not shutil.which(version_cmd[0]):
            print(f"skip {name}: not on PATH", file=sys.stderr)
            continue
        v = subprocess.run(version_cmd, capture_output=True, text=True)
        found.append((name, ((v.stdout or v.stderr).strip().splitlines() or ["?"])[0], build))
    if len(found) < 2:
        sys.exit("need at least two runtimes on PATH")

    results = {"runtimes": [{"name": n, "version": v} for n, v, _ in found], "guests": []}
    with tempfile.TemporaryDirectory() as work:
        empty = os.path.join(work, "empty")
        for g in guests:
            wasm = os.path.join(guests_dir, g["file"])
            runs = {}
            for name, _, build in found:
                shutil.rmtree(empty, ignore_errors=True)
                os.mkdir(empty)
                runs[name] = run_one(build("empty", wasm), work)
            # Group runtimes by what they observably did.
            groups = {}
            for name, r in runs.items():
                groups.setdefault((r["outcome"], r["stdout"]), []).append(name)
            agree = len(groups) == 1
            results["guests"].append({"seed": g["seed"], "file": g["file"], "agree": agree, "runs": runs})
            summary = "agree" if agree else "DISAGREE " + " | ".join(
                f"{'+'.join(names)}: {o}" for (o, _), names in groups.items())
            print(f"seed {g['seed']:<6} {runs[found[0][0]]['outcome']:<7} {summary}", flush=True)

    with open(os.path.join(out_dir, "differential.json"), "w") as f:
        json.dump(results, f, indent=2)
    with open(os.path.join(out_dir, "DIFFERENTIAL.md"), "w", encoding="utf-8") as f:
        f.write(markdown(results))
    sys.exit(0 if all(g["agree"] for g in results["guests"]) else 1)


def markdown(results):
    gs = results["guests"]
    bad = [g for g in gs if not g["agree"]]
    names = [r["name"] for r in results["runtimes"]]
    traps = sum(1 for g in gs if next(iter(g["runs"].values()))["outcome"] == "trap")
    out = [
        f"**{len(gs) - len(bad)} / {len(gs)}** random guests ran the same under "
        + ", ".join(f"{r['name']} `{r['version']}`" for r in results["runtimes"])
        + f" ({traps} of them trap on purpose).",
        "",
    ]
    if bad:
        out += ["| Seed | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
        for g in bad:
            cells = []
            for n in names:
                r = g["runs"][n]
                cells.append(f"{r['outcome']}, stdout `{r['stdout'].strip()[-24:] or '(none)'}`")
            out.append(f"| {g['seed']} | " + " | ".join(cells) + " |")
        out += ["", "Reproduce with `wasm-hostile generate DIR --seed S --count 1`.", ""]
    return "\n".join(out)


if __name__ == "__main__":
    main()
