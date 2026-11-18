"""Forecast a serial Lean build of the currently checked mathematics inventory."""

import argparse
from collections import defaultdict
from graphlib import TopologicalSorter
from hashlib import sha256
import json
from pathlib import Path
import re
from statistics import median_high
import tomllib

from build_lean_serial import source_path


ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
BENCH = ROOT / "docs/benchmarks"
TARGET = BENCH / "mathematics-release-build-forecast.json"
PLAN = BENCH / "mathematics-finish-rounds.json"
STATE = ROOT / "outputs/research/mathematics/controller-wip.json"
ROOT_RECEIPTS = (
    "paper-scope-all-43.json", "challenge-mathematics-1-66.json",
    "curve-arithmetic-model-source-checkpoint.json", "schoof-complexity-source-checkpoint.json",
    "sea-complexity-source-checkpoint.json",
)
BASE_MEMORY_MIB = 2048


def load(path):
    return json.loads(path.read_bytes())


def relative(path):
    return path.relative_to(ROOT).as_posix()


def proof_layers(receipt):
    yield receipt
    if receipt.get("freshArithmeticAudit", {}).get("passed"):
        yield receipt["freshArithmeticAudit"]


def registered_receipts(plan):
    paths = {BENCH / name for name in ROOT_RECEIPTS}
    for row in plan["rounds"]:
        for item in row.get("executionPacket", {}).get("obligations", []):
            if item["status"] == "checked":
                paths.update(ROOT / evidence["receipt"] for evidence in item["acceptedEvidence"])
        paths.update(ROOT / evidence["receipt"] for evidence in row.get("checkedPartialEvidence", []))
        paths.update(ROOT / path for path in row.get("inputEvidence", []) if path.endswith(".json"))
    return sorted(path for path in paths if path.parent == BENCH and path != TARGET and path.is_file())


def build_graph(registered, known_imports, protected):
    config = tomllib.loads((LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    needs = {library["name"]: library.get("needs", []) for library in config["lean_lib"]}
    graph = {}
    pending = list(registered)
    while pending:
        module = pending.pop()
        if module in graph:
            continue
        path = source_path(module)
        assert relative(path) not in protected, "A protected proof draft entered the candidate graph."
        assert path.resolve(strict=True).is_relative_to(LEAN.resolve()), module
        imports = known_imports.get(module)
        if imports is None:
            text = path.read_text(encoding="utf-8")
            imports = [name for line in re.findall(r"^(?:(?:public|private|meta) )*import ([^\n]+)", text, re.M)
                       for name in line.split("--", 1)[0].split() if name != "all"]
        local = set(name for name in [*imports, *needs.get(module, [])] if source_path(name).is_file())
        assert not {relative(source_path(name)) for name in local}.intersection(protected)
        graph[module] = sorted(local)
        pending.extend(local - graph.keys())
    order = list(TopologicalSorter(dict(sorted(graph.items()))).static_order())
    assert len(order) == len(set(order)) == len(graph)
    index = {module: i for i, module in enumerate(order)}
    assert all(index[dependency] < index[module] for module, imports in graph.items() for dependency in imports)
    return order, graph


def forecast():
    plan = load(PLAN)
    protected = set(load(STATE)["protectedSourceSha256"])
    toolchain = (LEAN / "lean-toolchain").read_text(encoding="utf-8").strip()
    assert toolchain == "leanprover/lean4:v4.35.0-rc3"
    hashes = {}
    lean_root = LEAN.resolve()

    def source_hashes(path):
        if path not in hashes:
            assert path not in protected
            source = (ROOT / path).resolve(strict=True)
            assert source.is_relative_to(lean_root), path
            raw = source.read_bytes()
            hashes[path] = (sha256(raw).hexdigest(), sha256(raw.replace(b"\r\n", b"\n")).hexdigest())
        return hashes[path]

    registered = set()
    root_receipt_hashes = {}
    for path in registered_receipts(plan):
        raw = path.read_bytes()
        receipt = json.loads(raw)
        if not receipt.get("passed") or not receipt.get("pureMathematicsOnly"):
            continue
        pinned = False
        for layer in proof_layers(receipt):
            for field in ("sourceSha256", "sourceSha256Lf", "prerequisiteSourceSha256"):
                for source, expected in layer.get(field, {}).items():
                    if source.startswith("lean/") and source.endswith(".lean"):
                        assert expected in source_hashes(source), (relative(path), source)
                        registered.add(source[5:-5].replace("/", "."))
                        pinned = True
        if pinned:
            root_receipt_hashes[relative(path)] = sha256(raw).hexdigest()
    papers = load(BENCH / ROOT_RECEIPTS[0])
    challenges = load(BENCH / ROOT_RECEIPTS[1])
    assert papers["passed"] and papers["allRequiredPaperSubsetsAccepted"] and challenges["passed"]
    order, graph = build_graph(registered, papers["importGraph"], protected)
    source_by_module = {module: relative(source_path(module)) for module in order}
    scoped_hashes = {module: set(source_hashes(path)) for module, path in source_by_module.items()}

    timings = defaultdict(dict)
    memory = {}
    historical_cap_failures = defaultdict(set)
    for path in sorted(BENCH.glob("*.json")):
        if path == TARGET:
            continue
        receipt = load(path)
        if not isinstance(receipt, dict) or not receipt.get("passed") or not receipt.get("pureMathematicsOnly"):
            continue
        if receipt.get("toolchain", toolchain) != toolchain:
            continue
        for key in ("sourceCompilation", "sourceChecks"):
            checks = receipt.get(key, {})
            if not isinstance(checks, dict):
                continue
            for module, check in checks.items():
                if module not in graph or not isinstance(check, dict):
                    continue
                if check.get("module", module) != module or check.get("sourceSha256") not in scoped_hashes[module]:
                    continue
                if check.get("exitCode") != 0 or not check.get("sourceStableDuringCompilation"):
                    continue
                pins = check.get("projectDependencySha256", {})
                if any(p in protected or not p.startswith("lean/") or not (ROOT / p).is_file()
                       or expected not in source_hashes(p) for p, expected in pins.items()):
                    continue
                seconds = check.get("compilerSeconds", check.get("seconds"))
                cap = check.get("memoryCapMiB")
                if isinstance(seconds, (int, float)) and seconds > 0 and isinstance(cap, int):
                    timings[module].setdefault((seconds, cap), relative(path))
                peak = receipt.get("windowsMemoryChecks", {}).get(module, {}).get("peakJobMemoryMiB")
                if isinstance(peak, (int, float)) and peak > BASE_MEMORY_MIB:
                    if peak > memory.get(module, {}).get("peakJobMemoryMiB", 0):
                        memory[module] = {"peakJobMemoryMiB": peak, "receipt": relative(path)}
        for check in receipt.get("lowerCapFailureEvidence", {}).values():
            if not isinstance(check, dict):
                continue
            module = check.get("module")
            if module in graph and check.get("exitCode") not in (None, 0):
                if check.get("windowsJobMemoryCapMiB", BASE_MEMORY_MIB + 1) <= BASE_MEMORY_MIB:
                    historical_cap_failures[module].add(relative(path))

    selected = {}
    for module in order:
        if module in timings:
            seconds, cap = median_high(timings[module])
            selected[module] = {"seconds": seconds, "leanCapMiB": cap, "receipt": timings[module][seconds, cap]}
    untimed = [module for module in order if module not in selected]
    observed = [row["seconds"] for row in selected.values()]
    assert observed and len(selected) + len(untimed) == len(order)
    config_pins = {relative(path): sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                   for path in (LEAN / "lakefile.toml", LEAN / "lake-manifest.json", LEAN / "lean-toolchain")}
    return {
        "passed": True,
        "pureMathematicsOnly": True,
        "scope": "Provisional serial forecast for currently checked Lean sources and their local dependencies.",
        "toolchain": toolchain,
        "buildConfigurationSha256Lf": config_pins,
        "registeredSourceCount": len(registered),
        "dependencyOnlySourceCount": len(graph) - len(registered),
        "serialModuleCount": len(order),
        "serialOrder": order,
        "graphSha256": sha256(json.dumps(graph, sort_keys=True).encode()).hexdigest(),
        "acceptedChallengeRows": len(challenges["acceptedChallengeIds"]),
        "openChallengeIds": challenges["remainingChallengeIds"],
        "rootReceiptSha256": root_receipt_hashes,
        "timedModuleCount": len(selected),
        "retainedCompilerSecondsSubtotal": round(sum(observed), 3),
        "selectedExactSourceTimings": selected,
        "untimedModuleCount": len(untimed),
        "untimedModules": untimed,
        "observedMedianHighSeconds": median_high(observed),
        "illustrativeUntimedMedianProjectionSeconds": round(len(untimed) * median_high(observed), 3),
        "memory": {
            "referenceMiB": BASE_MEMORY_MIB,
            "observedJobPeaksAboveReference": memory,
            "selectedRunsWithHigherLeanCap": [module for module, timing in selected.items()
                                              if timing["leanCapMiB"] > BASE_MEMORY_MIB],
            "retainedLowerCapFailureHistoryByModule": {module: sorted(paths) for module, paths in sorted(historical_cap_failures.items())},
        },
        "publishedCombinedBaseline": 8691,
        "freshCombinedSourceBuild": False,
        "finalReleaseInventoryFrozen": False,
        "completeF23T3": False,
        "completeGoal": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("record", "verify"))
    args = parser.parse_args()
    result = forecast()
    if args.mode == "record":
        TARGET.write_bytes((json.dumps(result, indent=2) + "\n").replace("\n", "\r\n").encode("utf-8"))
    else:
        assert result == load(TARGET), "The forecast differs from the current checked-source inventory or measurements."
    fields = ("passed", "serialModuleCount", "timedModuleCount", "retainedCompilerSecondsSubtotal",
              "illustrativeUntimedMedianProjectionSeconds", "finalReleaseInventoryFrozen")
    print(json.dumps({field: result[field] for field in fields}))


if __name__ == "__main__":
    main()
