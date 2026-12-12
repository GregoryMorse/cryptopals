"""Compile a checked Lean schedule from source without project build objects.

First run forecast_tracked_lean.py verify --emit-plan. Select a focused closure
or 'all'. Only the compiler and external package builds are reused. The output
covers the selected Lean declarations, never host behavior or physical laws.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
import time
import tomllib
from pathlib import Path

import forecast_tracked_lean as forecast
from check_lean_components import peak_working_set
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, LEAN_MEMORY_MIB

ROOT, LEAN = forecast.ROOT, forecast.LEAN
OUTPUT = ROOT / "outputs/proof-coverage"
PLAN = OUTPUT / "tracked-plan.json"
check = forecast.check
fingerprint = forecast.fingerprint


def checked_scope(plan, forecast_data, group):
    meta = forecast_data["graph"]
    order, graph = plan["serialOrder"], plan["allPrerequisites"]
    checks = [
        (graph, meta["graphSha256"]),
        (order, meta["serialOrderSha256"]),
        (plan["projectImports"], meta["projectImportsSha256"]),
        (plan["sourcePins"], forecast_data["sourceAndGitPinsSha256"]),
        (plan["queries"], forecast_data["scanner"]["queryScheduleSha256"]),
    ]
    check(
        all(fingerprint(data) == digest for data, digest in checks),
        "Stale build or query plan. Recreate it from the verified forecast.",
    )
    check(plan["toolchain"] == forecast_data["toolchain"], "Toolchain mismatch")
    check(
        set(graph) == set(order) and len(graph) == len(order),
        "Incomplete or duplicate serial order",
    )
    if group == "all":
        wanted = set(order)
        expected = forecast_data["allTracked"]
    else:
        roots = forecast_data["focusedRoots"][group]
        wanted = forecast.closure(graph, roots)
        expected = forecast_data["focusedClosures"][group]
    check(
        fingerprint(sorted(wanted)) == expected["moduleSetSha256"],
        "Wrong dependency closure",
    )
    selected = [m for m in order if m in wanted]
    ready = set()
    for module in selected:
        check(set(graph[module]) <= ready, f"Bad prerequisite order at {module}")
        ready.add(module)
    return selected


def check_pins(paths, pins):
    git_tree, _ = forecast.sources()
    fmt = forecast.git("rev-parse", "--show-object-format").decode().strip()
    for path in [*paths.values(), *forecast.CONFIG_FILES]:
        current = forecast.pin_bytes(
            path, (ROOT / path).read_bytes(), git_tree[path], fmt
        )
        check(current == pins[path], f"Stale planned source {path}")


def exact_queries(output, expected):
    found = DEPENDENCIES.findall(output)
    check(
        [n for n, _ in found] == expected, "Missing, extra or reordered axiom queries"
    )
    result = {}
    for name, raw in found:
        axioms = sorted(x.strip() for x in raw.split(",") if x.strip())
        check(set(axioms) <= ALLOWED_AXIOMS, f"Unapproved axioms for {name}: {axioms}")
        check(
            result.setdefault(name, axioms) == axioms, f"Inconsistent axioms for {name}"
        )
    return result


def caps(library, package):
    values = [LEAN_MEMORY_MIB]
    for args in (
        package.get("weakLeanArgs", []),
        library.get("weakLeanArgs", []),
        library.get("moreLeanArgs", []),
    ):
        if args:
            check(
                len(args) == 2 and args[0] == "-M",
                f"Unmodeled flags in {library.get('name', 'generated audit')}",
            )
            values.append(int(args[1]))
    return sorted({v for v in values if v >= LEAN_MEMORY_MIB})


def compile_one(exe, work, env, name, limits, generated=False):
    base = work if generated else LEAN
    source = base.joinpath(*name.split(".")).with_suffix(".lean")
    args = [f"--root={base}"]
    if not generated:
        dest = work.joinpath(*name.split(".")).with_suffix(".olean")
        dest.parent.mkdir(parents=True, exist_ok=True)
        args.extend(["-o", str(dest)])
    attempts = []
    for limit in limits:
        start = time.monotonic()
        with subprocess.Popen(
            [str(exe), "-M", str(limit), *args, str(source)],
            cwd=LEAN,
            env=env,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as run:
            out, err = run.communicate()
            peak = peak_working_set(run)
        attempts.append(
            {
                "seconds": round(time.monotonic() - start, 3),
                "leanCapMiB": limit,
                "peakWorkingSetBytes": peak,
                "exitCode": run.returncode,
                "warnings": out.count("warning:"),
            }
        )
        if (
            run.returncode
            and "excessive memory consumption" in err
            and limit < limits[-1]
        ):
            continue
        if run.returncode or err.strip() or "declaration uses 'sorry'" in out:
            raise RuntimeError(f"{name} failed\n{err[-900:]}\n{out[-1800:]}")
        return out, attempts
    raise RuntimeError(f"{name} failed with all memory caps")


def isolated_env(work):
    packages = LEAN / ".lake/packages"
    externals = sorted(packages.glob("*/.lake/build/lib/lean"))
    check(externals, "Missing prebuilt external packages")
    return dict(
        os.environ,
        LEAN_NUM_THREADS="1",
        LEAN_PATH=os.pathsep.join(str(p.resolve()) for p in (work, *externals)),
    )


def execute(exe, work, modules, jobs, config):
    libraries = {lib["name"]: lib for lib in config["lean_lib"]}
    env = isolated_env(work)
    runs, dependencies = {}, {}
    total = len(modules) + len(jobs["generated"])
    checks = 0

    def audit(name, expected, limits, generated=False):
        nonlocal checks
        out, attempts = compile_one(exe, work, env, name, limits, generated)
        hits = exact_queries(out, expected)
        for key, axioms in hits.items():
            check(
                dependencies.setdefault(key, axioms) == axioms,
                f"Different axioms for {key}",
            )
        checks += len(expected)
        runs[name] = attempts
        if len(runs) % 10 == 0 or len(runs) == total:
            print(f"{len(runs)}/{total} compilers, {checks} queries", flush=True)

    for name in modules:
        audit(name, jobs["static"].get(name, []), caps(libraries[name], config))
    for i, job in enumerate(jobs["generated"]):
        name = f"GeneratedClosureQuery{i:04d}"
        check(name not in libraries, "Generated name collision")
        lines = [f"import {m}" for m in job["imports"]] + [
            f"#print axioms {n}" for n in job["names"]
        ]
        (work / (name + ".lean")).write_text(
            "\n".join(lines) + "\n", encoding="utf-8", newline="\n"
        )
        audit(name, job["names"], caps({}, config), True)
    return runs, dependencies, checks


def run(group):
    plan = json.loads(PLAN.read_bytes())
    reference = json.loads(forecast.TARGET.read_bytes())
    modules = checked_scope(plan, reference, group)
    selected = set(modules)
    paths = {m: p for m, p in forecast.sources()[1].items() if m in selected}
    check(len(paths) == len(modules), "Absent tracked source")
    check_pins(paths, plan["sourcePins"])
    exe = forecast.toolchain_path(plan["toolchain"], None)
    config = tomllib.loads((LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    _, jobs, inventory = forecast.proof_inventory(paths, plan["projectImports"])
    if group == "all":
        check(jobs == plan["queries"], "Changed combined query schedule")
    print(
        f"Fresh closure: {len(modules)} modules, "
        f"{inventory['publicNamesAtProjectRoot']} public root names",
        flush=True,
    )
    with tempfile.TemporaryDirectory(prefix="lean-closure-") as raw:
        runs, axioms, checks = execute(exe, Path(raw), modules, jobs, config)
    check_pins(paths, plan["sourcePins"])
    check(
        len(axioms) == inventory["queryNamesRoundTripped"], "Inconsistent query count"
    )
    rows = [attempt for series in runs.values() for attempt in series]
    peaks = [
        r["peakWorkingSetBytes"] for r in rows if r["peakWorkingSetBytes"] is not None
    ]
    summary = {
        "modules": len(modules),
        "queries": checks,
        "distinctNames": len(axioms),
        "serialSeconds": round(sum(r["seconds"] for r in rows), 3),
        "warnings": sum(r["warnings"] for r in rows),
        "memoryRetries": len(rows) - len(runs),
        "peakWorkingSetBytes": max(peaks, default=None),
    }
    receipt = {
        "passed": True,
        "scope": group,
        "toolchain": plan["toolchain"],
        "summary": summary,
        "freshProjectSources": True,
        "allTrackedProjectModules": group == "all",
        "sourcePins": {
            p: plan["sourcePins"][p] for p in [*paths.values(), *forecast.CONFIG_FILES]
        },
        "serialOrder": modules,
        "queryScheduleSha256": fingerprint(jobs),
        "inventory": inventory,
        "allowedAxioms": sorted(ALLOWED_AXIOMS),
        "axioms": axioms,
        "compilations": runs,
        "limits": [
            "Prebuilt external packages from the local Lean installation.",
            "Direct Lean compilation with no clean-checkout Lake certification.",
            "Queries cover selected root declarations and static audits.",
            "Vendored declarations outside static audits are not enumerated.",
        ],
    }
    target = OUTPUT / f"clean-closure-{group}.json"
    target.write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"{target.name}: {summary}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    scopes = json.loads(forecast.TARGET.read_bytes())["focusedRoots"]
    parser.add_argument("group", choices=[*scopes, "all"])
    args = parser.parse_args()
    run(args.group)


if __name__ == "__main__":
    main()
