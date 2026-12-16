#!/usr/bin/env python3
"""Run real WASI programs under hostbound's default policy and Wasmtime.

    real_programs.py <wasi-testsuite tests dir> <out dir> [hostbound] [wasmtime] [apps dir]

The programs are the prebuilt wasm32-wasip1 tests of the WASI test suite
(https://github.com/WebAssembly/wasi-testsuite, branch prod/testsuite-base):
Rust, C and AssemblyScript programs compiled by their usual toolchains, each
with a JSON file giving its arguments, environment, a directory to mount as
`/`, and the exit code and output it must produce. They were written to test
WASI implementations, not hostbound.

Each program runs the way the suite's own Wasmtime adapter runs it, under
hostbound with its default policy and under plain Wasmtime, each with a fresh
copy of its directory. A program that passes under Wasmtime but fails under
hostbound is a false positive of hostbound's defaults: legitimate code the
policy stops. Programs that fail under Wasmtime too say nothing about the
policy and are reported apart.

With an apps dir, also runs real applications from VMware's WebAssembly
Language Runtimes found there (python.wasm: python-3.12.0.wasm, ruby.wasm:
ruby-3.2.2-slim.wasm) on a small script each. An application hostbound
refuses under its defaults is run again with the one limit it reported
raised, to show which default stood in the way.

Writes results.json and REAL_PROGRAMS.md to the out dir.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

WALL_S = 120

# (name, file, arguments, expected stdout)
APPS = [
    ("python-3.12", "python.wasm",
     ["-c", "import json, hashlib, re; "
            "print(json.dumps(sorted({'b': 2, 'a': 1}.items()))); "
            "print(hashlib.sha256(b'hostbound').hexdigest()[:12]); "
            "print(len(re.findall(r'[0-9]', 'a1b22c333')))"],
     None),
    ("ruby-3.2-slim", "ruby.wasm",
     ["-e", "puts [1, 2, 3].sum; puts 'hostbound'.reverse; puts (1..20).select(&:even?).size"],
     "6\ndnuobtsoh\n10\n"),
]

# What to raise when hostbound names a limit, and the hostbound flags for it.
RAISE = [
    ("module is", "max_module_bytes = 16777216", "max_module_bytes = 67108864"),
    ("compiling the module took longer", None, None),
    ("memory budget", "memory_budget_bytes = 67108864", "memory_budget_bytes = 536870912"),
    ("fuel exhausted", "fuel = 500000000", "fuel = 50000000000"),
    ("timed out", "timeout_ms = 5000", "timeout_ms = 60000"),
]


def programs(root):
    for lang in ("rust", "c", "assemblyscript"):
        d = os.path.join(root, lang, "testsuite", "wasm32-wasip1")
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            if not name.endswith(".wasm"):
                continue
            stem = name[: -len(".wasm")]
            spec_path = os.path.join(d, stem + ".json")
            spec = {}
            if os.path.exists(spec_path):
                with open(spec_path) as f:
                    spec = json.load(f)
            yield f"{lang}/{stem}", os.path.join(d, name), spec, d


def command(runtime, binary, module, spec, mount):
    env = spec.get("env", {})
    args = spec.get("args", [])
    if runtime == "hostbound":
        cmd = [binary, "run", "--wasi"]
        for k, v in env.items():
            cmd += ["--env", f"{k}={v}"]
        if mount:
            cmd += ["--dir", f"{mount}:/"]
        return cmd + [module, "--", *args]
    cmd = [binary, "run"]
    for k, v in env.items():
        cmd += ["--env", f"{k}={v}"]
    if mount:
        cmd += ["--dir", f"{mount}::/"]
    return cmd + [module, *args]


def run_one(runtime, binary, module, spec, test_dir):
    with tempfile.TemporaryDirectory() as tmp:
        mount = None
        if spec.get("root"):
            mount = os.path.join(tmp, "root")
            shutil.copytree(os.path.join(test_dir, spec["root"]), mount, symlinks=True)
        start = time.monotonic()
        try:
            p = subprocess.run(command(runtime, binary, module, spec, mount),
                               capture_output=True, timeout=WALL_S, cwd=tmp)
            code, out, err = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            code, out, err = None, b"", f"still running after {WALL_S} s".encode()
        elapsed = time.monotonic() - start
    want = spec.get("exit_code", 0)
    problems = []
    if code != want:
        problems.append(f"exit {code}, expected {want}")
    if "stdout" in spec and out.decode(errors="replace") != spec["stdout"]:
        problems.append("stdout differs")
    if "stderr" in spec and err.decode(errors="replace") != spec["stderr"]:
        problems.append("stderr differs")
    first = next((line for line in err.decode(errors="replace").splitlines() if line.strip()), "")
    return {"passed": not problems, "exit": code, "problems": problems,
            "stderr": first[:300], "elapsed_s": round(elapsed, 3)}


def run_app(runtime, binary, module, args, policy=None):
    if runtime == "hostbound":
        cmd = [binary, "run", "--wasi"]
        if policy:
            cmd += ["--policy", policy]
        cmd += [module, "--", *args]
    else:
        cmd = [binary, "run", module, *args]
    start = time.monotonic()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=WALL_S)
        code, out, err = p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        code, out, err = None, "", f"still running after {WALL_S} s"
    first = next((x for x in err.splitlines() if x.startswith("hostbound:")), "") or \
        next((x for x in err.splitlines() if x.strip()), "")
    return {"exit": code, "stdout": out, "stderr": first[:300],
            "elapsed_s": round(time.monotonic() - start, 3)}


def apps(apps_dir, hostbound, wasmtime, out_dir):
    rows = []
    default_policy = subprocess.run([hostbound, "policy"], capture_output=True, text=True).stdout
    for name, file, args, want in APPS:
        module = os.path.join(apps_dir, file)
        if not os.path.exists(module):
            continue
        w = run_app("wasmtime", wasmtime, module, args)
        want = w["stdout"] if want is None and w["exit"] == 0 else want
        w["passed"] = w["exit"] == 0 and w["stdout"] == want
        h = run_app("hostbound", hostbound, module, args)
        h["passed"] = h["exit"] == 0 and h["stdout"] == want
        raised, policy_text = [], default_policy
        while not h["passed"] and len(raised) < len(RAISE):
            step = next((x for x in RAISE if x[0] in h["stderr"] and x[0] not in raised), None)
            if step is None or step[1] is None:
                break
            raised.append(step[0])
            policy_text = policy_text.replace(step[1], step[2])
            path = os.path.join(out_dir, f"{name}.policy.toml")
            with open(path, "w") as f:
                f.write(policy_text)
            h = run_app("hostbound", hostbound, module, args, path)
            h["passed"] = h["exit"] == 0 and h["stdout"] == want
        h["raised"] = [x[2] for x in RAISE if x[0] in raised]
        rows.append({"app": name, "module_bytes": os.path.getsize(module),
                     "wasmtime": w, "hostbound": h})
        print(f"{name:<16} wasmtime {'pass' if w['passed'] else 'fail'} {w['elapsed_s']} s  "
              f"hostbound {'pass' if h['passed'] else 'fail'} {h['elapsed_s']} s  "
              f"raised {h['raised']}  {h['stderr'][:100]}", flush=True)
    return rows


def main():
    # Programs run in a fresh temporary directory, so every path given here
    # must be absolute; a bare command name is left for PATH to find.
    def given(i, default):
        arg = sys.argv[i] if len(sys.argv) > i else default
        return os.path.abspath(arg) if arg and os.path.dirname(arg) else arg

    tests, out_dir = os.path.abspath(sys.argv[1]), sys.argv[2]
    hostbound = given(3, "hostbound")
    wasmtime = given(4, "wasmtime")
    apps_dir = os.path.abspath(sys.argv[5]) if len(sys.argv) > 5 else None
    os.makedirs(out_dir, exist_ok=True)
    app_rows = apps(apps_dir, hostbound, wasmtime, out_dir) if apps_dir else []
    results = []
    for name, module, spec, test_dir in programs(tests):
        row = {"program": name}
        for runtime, binary in (("hostbound", hostbound), ("wasmtime", wasmtime)):
            row[runtime] = run_one(runtime, binary, module, spec, test_dir)
        results.append(row)
        h, w = row["hostbound"], row["wasmtime"]
        mark = "ok" if h["passed"] else ("FALSE POSITIVE" if w["passed"] else "both fail")
        print(f"{name:<55} hostbound {'pass' if h['passed'] else 'fail'}  "
              f"wasmtime {'pass' if w['passed'] else 'fail'}  {mark}  {h['stderr'][:80]}",
              flush=True)
    with open(os.path.join(out_dir, "results.json"), "w") as f:
        json.dump({"programs": results, "apps": app_rows}, f, indent=2)
    with open(os.path.join(out_dir, "REAL_PROGRAMS.md"), "w") as f:
        f.write(markdown(results) + apps_markdown(app_rows))


def apps_markdown(rows):
    if not rows:
        return ""
    out = ["### Applications", "",
           "| Application | Module | Wasmtime | hostbound defaults | Raised to pass |",
           "|---|---|---|---|---|"]
    for r in rows:
        w, h = r["wasmtime"], r["hostbound"]
        hb = "pass" if h["passed"] and not h["raised"] else (
            "refused" if h["raised"] else f"fail: `{h['stderr'][:100]}`")
        fix = ", ".join(f"`{x}`" for x in h["raised"]) or ("none needed" if h["passed"] else "not found")
        if h["raised"] and not h["passed"]:
            fix += f" (still fails: `{h['stderr'][:80]}`)"
        out.append(f"| {r['app']} | {r['module_bytes'] / 2**20:.1f} MiB | "
                   f"{'pass' if w['passed'] else 'fail'} ({w['elapsed_s']} s) | {hb} | {fix} |")
    return "\n".join(out) + "\n"


def markdown(results):
    n = len(results)
    both = [r for r in results if r["hostbound"]["passed"] and r["wasmtime"]["passed"]]
    false_pos = [r for r in results if not r["hostbound"]["passed"] and r["wasmtime"]["passed"]]
    only_hb = [r for r in results if r["hostbound"]["passed"] and not r["wasmtime"]["passed"]]
    neither = [r for r in results if not r["hostbound"]["passed"] and not r["wasmtime"]["passed"]]
    out = [
        f"{n} programs of the WASI test suite (wasm32-wasip1), hostbound's default policy "
        "against plain Wasmtime.",
        "",
        "| | Programs |",
        "|---|---|",
        f"| Pass under both | {len(both)} |",
        f"| **Fail only under hostbound (false positives)** | **{len(false_pos)}** |",
        f"| Pass only under hostbound | {len(only_hb)} |",
        f"| Fail under both | {len(neither)} |",
        "",
    ]
    for title, rows in (("False positives", false_pos), ("Fail only under Wasmtime", only_hb),
                        ("Fail under both", neither)):
        if not rows:
            continue
        out += [f"### {title}", "", "| Program | hostbound | Wasmtime |", "|---|---|---|"]
        for r in rows:
            cell = lambda x: "pass" if x["passed"] else (
                "; ".join(x["problems"]) + (f": `{x['stderr'][:120]}`" if x["stderr"] else ""))
            out.append(f"| `{r['program']}` | {cell(r['hostbound'])} | {cell(r['wasmtime'])} |")
        out.append("")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    main()
