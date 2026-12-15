"""Recheck the interval and integer proofs on the pinned Lean toolchain.

Use the tracked source plan for the project's import graph. Reuse only
source-build checkpoints whose inputs match, then always recompile the
supplements and compare their exact theorem and axiom lists.
"""

import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import check_live_closure_ledger as ledger
import replay_clean_lean as clean
from replay_tracked_lean import compile_one, exact_queries, isolated_env

ORDER = (
    "CheckIntervalGrowth",
    "CheckIntervalArithmetic",
    "CheckIntervalStorage",
    "CheckIntervalBitCost",
    "CheckIntervalPrimitives",
    "CheckIntervalVisits",
    "CheckIntervalBudget",
    "CheckIntervalWorkspace",
    "CheckCoprimePrefix",
    "CheckIntegerEuclid",
    "CheckIntegerBoundary",
    "CheckIntegerBudget",
    "CheckIntegerWorkspace",
    "CheckLiveBank",
    "CheckLiveSearch",
    "CheckLiveRefinement",
    "CheckLiveBoundary",
    "CheckLiveTrace",
    "CheckLiveWhole",
    "CheckReturnFrame",
    "CheckReturnPop",
    "CheckReturnRead",
    "CheckReturnWire",
    "CheckReturnExecution",
    "CheckReturnBuffers",
    "CheckReturnCaller",
    "CheckReturnSites",
    "CheckReturnBridge",
    "CheckReturnCoverage",
    "CheckPublicWidths",
)


def inputs(plan):
    data = json.loads(ledger.LEDGER.read_bytes())
    ledger.check_supplemental_bounds(data)
    pins = data["supplemental47and48"]
    parent, phase, budget, integer, live, returns, widths = (
        ledger.checked_json(pins[key], pins[key + "Sha256Lf"])
        for key in (
            "intervalGrowth",
            "intervalPhase",
            "intervalBudget",
            "integerBudget",
            "liveSpace",
            "returnSpace",
            "publicWidths",
        )
    )
    roots = (
        parent["imports"] + phase["additionalImports"] + integer["additionalImports"]
    )
    needed = clean.build.closure(plan["allPrerequisites"], roots)
    modules = [name for name in plan["serialOrder"] if name in needed]
    files = [clean.build.module_file(name) for name in modules]
    planned = {
        path: plan["sourcePins"][path]["sha256Lf"]
        for path in [*files, *clean.build.CONFIG_FILES]
    }
    clean.check(
        planned
        == parent["inputsSha256Lf"]
        | phase["additionalInputsSha256Lf"]
        | integer["additionalInputsSha256Lf"],
        "Interval dependency closure differs from the checked sources",
    )
    proofs = (
        phase["proofs"]
        | budget["proofs"]
        | integer["proofs"]
        | live["proofs"]
        | returns["proofs"]
        | widths["proofs"]
    )
    clean.check(
        set(proofs) == {f"scripts/{name}.lean" for name in ORDER},
        "Interval replay order and proof receipts disagree",
    )
    sources = {}
    for name in ORDER:
        path = f"scripts/{name}.lean"
        raw = clean.build.normalize_lf((ledger.ROOT / path).read_bytes())
        clean.check(sha256(raw).hexdigest() == proofs[path]["sha256Lf"], path)
        sources[name] = raw, proofs[path]["axiomDependencies"]
    return modules, sources


def run():
    if not __debug__:
        raise RuntimeError("Run the source checks without Python optimization")
    plan, forecast, _, _, preflight = clean.inputs()
    modules, sources = inputs(plan)
    exe = clean.build.toolchain_path(plan["toolchain"], None)
    print(f"Checking packages and {len(modules)} project imports", flush=True)
    external = clean.external_inputs(exe, plan["allPrerequisites"])
    base = clean.context(plan, forecast, preflight, external)
    clean.BASE.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="interval-", dir=clean.BASE) as tmp:
        source, work = Path(tmp) / "src", Path(tmp) / "obj"
        source.mkdir()
        work.mkdir()
        paths = clean.source_snapshot(plan, modules, source)
        _, _, reused = clean.execute(
            plan, modules, [], source, work, exe, base, clean.BASE / "objects", exact={}
        )
        print(f"Reused {reused} of {len(modules)} source checkpoints", flush=True)
        env = isolated_env(work)
        checks = 0
        for name, (raw, expected) in sources.items():
            (source / f"{name}.lean").write_bytes(raw)
            out, runs = compile_one(exe, work, env, name, [2048], source_root=source)
            clean.check(not runs[-1]["warnings"], f"Warnings in {name}")
            actual = exact_queries(out, list(expected))
            clean.check(actual == expected, f"Axiom lists changed for {name}")
            checks += len(actual)
            print(f"{name} passed {len(actual)} checks", flush=True)
        clean.replay.check_pins(paths, plan["sourcePins"])
        clean.check(inputs(plan) == (modules, sources), "Input drift during replay")
    print(f"Verified {checks} declarations and their exact axiom lists")


if __name__ == "__main__":
    run()
