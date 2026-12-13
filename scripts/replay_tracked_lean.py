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

import check_live_closure_ledger as ledger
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


def compile_one(exe, work, env, name, limits, generated=False, *, source_root=None):
    base = work if generated else source_root or LEAN
    source = base.joinpath(*name.split(".")).with_suffix(".lean")
    args = [f"--root={base}"]
    if not generated:
        dest = work.joinpath(*name.split(".")).with_suffix(".olean")
        dest.parent.mkdir(parents=True, exist_ok=True)
        args.extend(["-o", str(dest)])
    # Some curve price proofs emit relative diagnostic files during elaboration.
    # Give those writes a fresh sibling directory, even for the full selection.
    cwd = work / "compiler"
    cwd.mkdir(exist_ok=True)
    (work / "outputs/research/mathematics").mkdir(parents=True, exist_ok=True)
    attempts = []
    for limit in limits:
        start = time.monotonic()
        with subprocess.Popen(
            [str(exe), "-M", str(limit), *args, str(source)],
            cwd=cwd,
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
            and any("excessive memory consumption" in s for s in (out, err))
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


def execute(exe, work, modules, jobs, config, *, label="Closure"):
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
        name = f"Generated{label}Query{i:04d}"
        check(name not in libraries, "Generated name collision")
        lines = [f"import {m}" for m in job["imports"]] + [
            f"#print axioms {n}" for n in job["names"]
        ]
        (work / (name + ".lean")).write_text(
            "\n".join(lines) + "\n", encoding="utf-8", newline="\n"
        )
        audit(name, job["names"], caps({}, config), True)
    return runs, dependencies, checks


def supplemental_scope(plan, reference, roots):
    """Include every ancestor of the audited source groups in the numeric replay."""
    base = checked_scope(plan, reference, "66-numeric-domain")
    graph = plan["allPrerequisites"]
    check(roots and set(roots) <= graph.keys(), "Missing supplemental proof modules")
    wanted = forecast.closure(graph, roots)
    check(set(base) <= wanted, "Supplement omits the numeric proof")
    ready = set(base)
    additional = wanted - ready
    extension = [m for m in plan["serialOrder"] if m in additional]
    for module in extension:
        check(set(graph[module]) <= ready, f"Bad extension order at {module}")
        ready.add(module)
    return base, extension


def merge_queries(base, extra):
    """Shared imported theorems must give the same axiom list in both runs."""
    merged = dict(base)
    for name, used in extra.items():
        check(merged.setdefault(name, used) == used, f"Changed dependencies for {name}")
    return merged


def verify_supported_names(proofs, axioms):
    for name, expected in proofs["axiomDependencies"].items():
        check(
            axioms.get(name) == expected, f"Missing or changed supported result {name}"
        )
    check(
        set(proofs["theorems"]) == set(proofs["axiomDependencies"]),
        "Incomplete support receipt",
    )


def supported_groups(plan, reference):
    support = json.loads(
        (forecast.BENCH / "fault66-scoped-replay-proofs.json").read_bytes()
    )
    check(support["passed"], "Base support evidence failed")
    base, extra = supplemental_scope(plan, reference, support["freshModules"])
    for path, digest in support["sourceSha256LF"].items():
        check(plan["sourcePins"][path]["sha256Lf"] == digest, f"Changed proof {path}")
    return support, base, extra


def run_phases(exe, work, phases, paths, plan, config):
    runs, axioms, checks = {}, {}, 0
    for group in phases:
        selected = set(group)
        current = {m: p for m, p in paths.items() if m in selected}
        _, jobs, _ = forecast.proof_inventory(current, plan["projectImports"])
        label = "Support" if runs else "Closure"
        logs, deps, count = execute(exe, work, group, jobs, config, label=label)
        check(runs.keys().isdisjoint(logs.keys()), "Repeated compiler task")
        runs.update(logs)
        axioms = merge_queries(axioms, deps)
        checks += count
    return runs, axioms, checks


def registered_results(registry, jobs):
    """Require each registered name once, with its precise allowed dependencies."""
    expected = {}
    scheduled = {name for row in jobs["static"].values() for name in row}
    scheduled.update(name for row in jobs["generated"] for name in row["names"])
    for group in registry["axiomGroups"]:
        axioms = group["axioms"]
        check(
            axioms == sorted(set(axioms))
            and set(axioms) <= ALLOWED_AXIOMS
            and group["names"],
            "Invalid dependency group",
        )
        for name in group["names"]:
            check(name in scheduled, f"Unscheduled scoped declaration {name}")
            check(name not in expected, f"Repeated scoped declaration {name}")
            expected[name] = axioms
    check(len(expected) == registry["distinctNames"] > 0, "Scoped declaration count")
    return expected


def current_registration(plan, jobs):
    live = json.loads(ledger.LEDGER.read_bytes())
    registry = ledger.check_registration(live, plan)
    return live["scopedInventorySha256Lf"], registered_results(registry, jobs)


def compare_registered(registration, actual):
    digest, expected = registration
    for name, dependencies in expected.items():
        check(
            actual.get(name) == dependencies,
            f"Missing or changed scoped axiom list for {name}",
        )
    return {
        "inventorySha256Lf": digest,
        "distinctNames": len(expected),
        "dependenciesSha256": fingerprint(expected),
    }


def current_support():
    return ledger.supporting_proofs(json.loads(ledger.LEDGER.read_bytes()))


def support_union(groups):
    combined = {}
    for names in groups.values():
        for name, used in names.items():
            check(
                combined.setdefault(name, used) == used,
                f"Conflicting supporting dependencies for {name}",
            )
    return combined


def compare_support(groups, registered, actual):
    expected = support_union(groups)
    for name, used in expected.items():
        check(
            actual.get(name) == used and registered.get(name, used) == used,
            f"Missing or changed supporting axiom list for {name}",
        )
    return {
        "groups": {
            group: {
                "distinctNames": len(names),
                "dependenciesSha256": fingerprint(names),
            }
            for group, names in groups.items()
        },
        "distinctNames": len(expected),
        "alsoRegistered": len(expected.keys() & registered.keys()),
        "dependenciesSha256": fingerprint(expected),
    }


def run(group):
    plan = json.loads(PLAN.read_bytes())
    reference = json.loads(forecast.TARGET.read_bytes())
    if group == "66-supported":
        support, base, extra = supported_groups(plan, reference)
        modules = base + extra
    else:
        modules = checked_scope(plan, reference, group)
    selected = set(modules)
    paths = {m: p for m, p in forecast.sources()[1].items() if m in selected}
    check(len(paths) == len(modules), "Absent tracked source")
    check_pins(paths, plan["sourcePins"])
    exe = forecast.toolchain_path(plan["toolchain"], None)
    config = tomllib.loads((LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    _, jobs, inventory = forecast.proof_inventory(paths, plan["projectImports"])
    registration = None
    support = None
    if group == "all":
        check(jobs == plan["queries"], "Changed combined query schedule")
        registration = current_registration(reference, jobs)
        support = current_support()
    print(
        f"Fresh closure: {len(modules)} modules, "
        f"{inventory['publicNamesAtProjectRoot']} public root names",
        flush=True,
    )
    with tempfile.TemporaryDirectory(prefix="lean-closure-") as raw:
        if group == "66-supported":
            runs, axioms, checks = run_phases(
                exe, Path(raw), (base, extra), paths, plan, config
            )
            verify_supported_names(support, axioms)
        else:
            runs, axioms, checks = execute(exe, Path(raw), modules, jobs, config)
    check_pins(paths, plan["sourcePins"])
    if group == "all":
        check(
            current_registration(reference, jobs) == registration
            and current_support() == support,
            "Scoped registration changed during replay",
        )
    return save_receipt(
        group,
        plan,
        paths,
        modules,
        jobs,
        inventory,
        runs,
        axioms,
        checks,
        registration=registration,
        support=support,
    )


def save_receipt(
    group,
    plan,
    paths,
    modules,
    jobs,
    inventory,
    runs,
    axioms,
    checks,
    *,
    registration=None,
    support=None,
):
    check(
        len(axioms) == inventory["queryNamesRoundTripped"], "Inconsistent query count"
    )
    expected = {name for row in jobs["static"].values() for name in row}
    expected.update(name for row in jobs["generated"] for name in row["names"])
    check(
        set(axioms) == expected and checks >= len(expected), "Missing query in replay"
    )
    check(
        set(modules) <= runs.keys()
        and all(series[-1]["exitCode"] == 0 for series in runs.values()),
        "Incomplete compilation",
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
    if group == "all":
        check(registration is not None, "Missing scoped comparison")
        receipt["scopedComparison"] = compare_registered(registration, axioms)
        check(support, "Missing supporting proof groups")
        receipt["supportingComparison"] = compare_support(
            support, registration[1], axioms
        )
    if group == "66-supported":
        receipt["phases"] = ["numeric dependency closure", "remaining support modules"]
        receipt["limits"].append(
            "The schedule digest describes the union. Each phase generates its own "
            "supplemental queries and checks any repeated names for consistency."
        )
    target = OUTPUT / f"clean-closure-{group}.json"
    target.write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"{target.name}: {summary}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    scopes = json.loads(forecast.TARGET.read_bytes())["focusedRoots"]
    parser.add_argument("group", choices=[*scopes, "66-supported", "all"])
    args = parser.parse_args()
    run(args.group)


if __name__ == "__main__":
    main()
