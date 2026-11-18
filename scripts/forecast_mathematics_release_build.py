"""Forecast a serial Lean build of the currently checked mathematics inventory."""

import argparse
from collections import defaultdict
from graphlib import TopologicalSorter
from hashlib import sha256
import json
from math import inf
from pathlib import Path
import re
from statistics import median_high
import subprocess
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


def published_receipts():
    from inventory_mathematics_proofs import BASELINE_COMMIT, baseline_blobs

    paths = subprocess.check_output(
        ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", BASELINE_COMMIT, "--", "docs/benchmarks"],
        cwd=ROOT, encoding="utf-8",
    ).splitlines()
    for path, raw in baseline_blobs([path for path in paths if path.endswith(".json")]):
        yield path, sha256(raw).hexdigest(), json.loads(raw)


def exact_batch_timings(receipt, graph, sources, source_pins, toolchain):
    """Yield measurements whose target and transitive local sources match."""
    elapsed = receipt.get("moduleElapsedSeconds")
    pins = receipt.get("sourceSha256Lf")
    lean_cap = receipt.get("leanMemoryMiB")
    if (receipt.get("toolchain") != toolchain or not isinstance(elapsed, dict)
            or not isinstance(pins, dict) or type(lean_cap) is not int or lean_cap <= 0):
        return
    for module, seconds in elapsed.items():
        if module not in graph or type(seconds) not in (int, float) or not 0 < seconds < inf:
            continue
        pending = [module]
        checked = set()
        while pending:
            dependency = pending.pop()
            if dependency in checked:
                continue
            path = sources[dependency]
            expected = source_pins.get(path)
            if expected is None or pins.get(path) != expected["sha256Lf"]:
                break
            checked.add(dependency)
            pending.extend(graph[dependency])
        else:
            yield module, seconds, lean_cap, len(checked) - 1


def forecast(source_graph, source_pins, graph, order, inventory, graph_receipt_sha256):
    toolchain = source_graph["toolchain"]
    protected = {path.casefold() for path in load(STATE)["protectedSourceSha256"]}
    hashes = {}

    def source_hashes(path):
        if path not in hashes:
            assert path.casefold() not in protected, path
            source = (ROOT / path).resolve(strict=True)
            assert source.is_relative_to(LEAN) and relative(source) == path, path
            raw = source.read_bytes()
            lf = raw.replace(b"\r\n", b"\n")
            lf_hash = sha256(lf).hexdigest()
            if path in source_pins:
                assert lf_hash == source_pins[path]["sha256Lf"], path
            hashes[path] = {sha256(raw).hexdigest(), lf_hash, sha256(lf.replace(b"\n", b"\r\n")).hexdigest()}
        return hashes[path]

    def matching_context_pin(path, expected):
        return (
            path.startswith("lean/") and path.endswith(".lean") and path.casefold() not in protected
            and (ROOT / path).is_file() and expected in source_hashes(path)
        )

    source_by_module = {module: relative(source_path(module)) for module in order}

    timings = defaultdict(dict)
    memory = {}
    historical_cap_failures = defaultdict(set)
    batch_cap_failures = defaultdict(list)
    batch_sources = {}
    exact_name_query_times = {}

    def retain_peak(module, peak, receipt_path, windows_cap=None):
        if (type(peak) not in (int, float) or not BASE_MEMORY_MIB < peak < inf
                or peak <= memory.get(module, {}).get("peakJobMemoryMiB", 0)):
            return
        memory[module] = {"peakJobMemoryMiB": peak, "receipt": receipt_path}
        if type(windows_cap) is int and windows_cap > 0:
            memory[module]["windowsJobCapMiB"] = windows_cap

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
                if check.get("module", module) != module or check.get("sourceSha256") not in source_hashes(source_by_module[module]):
                    continue
                if check.get("exitCode") != 0 or not check.get("sourceStableDuringCompilation"):
                    continue
                pins = check.get("projectDependencySha256", {})
                if any(not matching_context_pin(p, expected) for p, expected in pins.items()):
                    continue
                seconds = check.get("compilerSeconds", check.get("seconds"))
                cap = check.get("memoryCapMiB")
                if isinstance(seconds, (int, float)) and seconds > 0 and isinstance(cap, int):
                    timings[module].setdefault((seconds, cap), {
                        "receipt": relative(path),
                        "observation": "current-source receipt",
                        "verifiedDependencyPinsInObservation": len(pins),
                        "contextPinsOutsideCandidate": sorted(pins.keys() - source_pins.keys()),
                    })
                peak = receipt.get("windowsMemoryChecks", {}).get(module, {}).get("peakJobMemoryMiB")
                retain_peak(module, peak, relative(path))
        batch = list(exact_batch_timings(receipt, graph, source_by_module, source_pins, toolchain))
        if batch:
            receipt_path = relative(path)
            batch_sources[receipt_path] = {
                "sha256": sha256(path.read_bytes()).hexdigest(),
                "sourceVerifiedModules": sorted(module for module, *_ in batch),
            }
            windows_cap = receipt.get("windowsJobCapMiB")
            peaks = receipt.get("modulePeakJobMiB")
            peaks = peaks if isinstance(peaks, dict) else {}
            for module, seconds, lean_cap, pin_count in batch:
                timings[module].setdefault((seconds, lean_cap), {
                    "receipt": receipt_path,
                    "observation": "fresh batch with transitive local source pins",
                    "verifiedDependencyPinsInObservation": pin_count,
                    "contextPinsOutsideCandidate": [],
                })
                retain_peak(module, peaks.get(module), receipt_path, windows_cap)
            failure = receipt.get("firstMemoryAttempt")
            if isinstance(failure, dict) and failure.get("outcome") == "out of memory":
                failed = failure.get("failedModule")
                failed_cap = failure.get("windowsJobCapMiB")
                peak = failure.get("peakJobMiB")
                if (failed in batch_sources[receipt_path]["sourceVerifiedModules"]
                        and type(failed_cap) is int and type(windows_cap) is int
                        and 0 < failed_cap < windows_cap
                        and type(peak) in (int, float) and 0 < peak < inf):
                    batch_cap_failures[failed].append({
                        "receipt": receipt_path,
                        "failedWindowsJobCapMiB": failed_cap,
                        "failedPeakJobMiB": peak,
                        "successfulRetryWindowsJobCapMiB": windows_cap,
                    })
        query = receipt.get("exactNameAxiomQuery")
        query = query if isinstance(query, dict) else {}
        module = query.get("module")
        seconds = query.get("seconds")
        query_names = receipt.get("theoremNames")
        if (module in graph and query.get("exitCode") == 0 and query.get("sourceStableDuringCompilation")
                and isinstance(seconds, (int, float)) and seconds > 0
                and isinstance(query_names, list) and query_names
                and query.get("sourceSha256") in source_hashes(source_by_module[module])):
            exact_name_query_times.setdefault(module, {
                "seconds": seconds,
                "reportedNames": len(query_names),
                "leanCapMiB": query["memoryCapMiB"],
                "receipt": relative(path),
            })
        for check in receipt.get("lowerCapFailureEvidence", {}).values():
            if not isinstance(check, dict):
                continue
            module = check.get("module")
            if module in graph and check.get("exitCode") not in (None, 0):
                if check.get("windowsJobMemoryCapMiB", BASE_MEMORY_MIB + 1) <= BASE_MEMORY_MIB:
                    historical_cap_failures[module].add(relative(path))

    baseline_batch_structure = None
    baseline_count = inventory["publishedCombinedBaseline"]
    current_timed_modules = set(timings)
    baseline_receipt_hashes = {}
    for path, digest, receipt in published_receipts():
        if (receipt.get("combinedMathematicalEndpoints") != baseline_count or not receipt.get("passed")
                or receipt.get("toolchain", toolchain) != toolchain):
            continue
        if path.endswith("/affine-arithmetic-work-proofs.json"):
            batches = receipt["axiomQueryBatches"]
            assert all(batch["exitCode"] == 0 for batch in batches)
            assert sum(batch["theorems"] for batch in batches) == baseline_count
            baseline_batch_structure = {
                "receipt": path,
                "receiptSha256": digest,
                "successfulBatchCount": len(batches),
                "reportedNames": baseline_count,
                "batchesWithElapsedSeconds": sum(isinstance(batch.get("seconds"), (int, float)) for batch in batches),
            }
        for module, check in receipt.get("directCompilation", {}).items():
            if module in current_timed_modules or module not in graph or not isinstance(check, dict):
                continue
            seconds, cap = check.get("seconds"), check.get("memoryCapMiB")
            if (check.get("module") != module or check.get("exitCode") != 0
                    or not isinstance(seconds, (int, float)) or seconds <= 0 or not isinstance(cap, int)
                    or check.get("sourceSha256") not in source_hashes(source_by_module[module])):
                continue
            timings[module].setdefault((seconds, cap), {
                "receipt": path,
                "observation": "published-baseline target-source match",
                "verifiedDependencyPinsInObservation": 0,
                "contextPinsOutsideCandidate": [],
            })
            baseline_receipt_hashes[path] = digest
    assert baseline_batch_structure is not None

    selected = {}
    for module in order:
        if module in timings:
            seconds, cap = median_high(timings[module])
            selected[module] = {"seconds": seconds, "leanCapMiB": cap, **timings[module][seconds, cap]}
    untimed = [module for module in order if module not in selected]
    observed = [row["seconds"] for row in selected.values()]
    assert observed and len(selected) + len(untimed) == len(order)
    compiler_seconds = round(sum(observed), 3)
    untimed_projection = round(len(untimed) * median_high(observed), 3)
    current_seconds = round(sum(selected[module]["seconds"] for module in sorted(current_timed_modules)), 3)
    return {
        "passed": True,
        "pureMathematicsOnly": True,
        "scope": "Provisional serial compiler forecast for the verified current Lean source graph.",
        "toolchain": toolchain,
        "candidateSourceGraphReceiptSha256": graph_receipt_sha256,
        "candidateInventorySha256": source_graph["candidateInventorySha256"],
        "candidateNameCount": source_graph["candidateNameCount"],
        "buildConfigurationSha256Lf": source_graph["buildConfigurationSha256Lf"],
        "registeredSourceCount": source_graph["directModules"],
        "dependencyOnlySourceCount": len(graph) - source_graph["directModules"],
        "serialModuleCount": len(order),
        "serialOrder": order,
        "graphSha256": source_graph["projectGraphSha256"],
        "acceptedChallengeRows": inventory["acceptedChallengeRows"],
        "openChallengeIds": inventory["openChallengeIds"],
        "rootReceiptSha256": inventory["receiptSha256"],
        "publishedBaselineCompileReceiptSha256": baseline_receipt_hashes,
        "timedModuleCount": len(selected),
        "timedFromCurrentSourceReceipts": len(current_timed_modules),
        "timedFromPublishedBaselineTargetSource": len(selected) - len(current_timed_modules),
        "retainedCompilerSecondsFromCurrentSourceReceipts": current_seconds,
        "retainedCompilerSecondsFromPublishedBaselineTargetSource": round(compiler_seconds - current_seconds, 3),
        "retainedCompilerSecondsSubtotal": compiler_seconds,
        "selectedExactSourceTimings": selected,
        "retainedFreshBatchReceipts": batch_sources,
        "untimedModuleCount": len(untimed),
        "untimedModules": untimed,
        "observedMedianHighSeconds": median_high(observed),
        "illustrativeUntimedMedianProjectionSeconds": untimed_projection,
        "illustrativeSerialCompilerSeconds": round(compiler_seconds + untimed_projection, 3),
        "exactNameAudit": {
            "publishedBaselineBatchStructure": baseline_batch_structure,
            "retainedQueryObservationsByModule": exact_name_query_times,
            "completeCandidateAuditRuntimeMeasured": False,
        },
        "memory": {
            "referenceMiB": BASE_MEMORY_MIB,
            "observedJobPeaksAboveReference": memory,
            "selectedRunsWithHigherLeanCap": [module for module, timing in selected.items()
                                              if timing["leanCapMiB"] > BASE_MEMORY_MIB],
            "retainedLowerCapFailureHistoryByModule": {module: sorted(paths) for module, paths in sorted(historical_cap_failures.items())},
            "retainedBatchJobMemoryFailuresByModule": dict(sorted(batch_cap_failures.items())),
        },
        "publishedCombinedBaseline": baseline_count,
        "publishedBaselineCommit": inventory["publishedBaselineCommit"],
        "freshCombinedSourceBuild": False,
        "finalReleaseInventoryFrozen": False,
        "completeF23T3": False,
        "completeGoal": False,
    }


def main():
    from audit_mathematics_source_graph import TARGET as GRAPH_RECEIPT, audit, verify_receipt
    from inventory_mathematics_proofs import TARGET as INVENTORY_RECEIPT

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("record", "verify"))
    parser.add_argument("--lean", type=Path)
    args = parser.parse_args()
    source_graph, pins, _, _, graph, order = audit(args.lean)
    verify_receipt(source_graph)
    inventory_raw = INVENTORY_RECEIPT.read_bytes()
    assert sha256(inventory_raw).hexdigest() == source_graph["candidateInventorySha256"]
    result = forecast(source_graph, pins, graph, order, json.loads(inventory_raw),
                      sha256(GRAPH_RECEIPT.read_bytes()).hexdigest())
    if args.mode == "record":
        TARGET.write_bytes((json.dumps(result, indent=2) + "\n").replace("\n", "\r\n").encode("utf-8"))
    else:
        assert result == load(TARGET), "The forecast differs from the current checked-source inventory or measurements."
    fields = ("passed", "serialModuleCount", "timedModuleCount", "timedFromPublishedBaselineTargetSource",
              "retainedCompilerSecondsSubtotal", "illustrativeSerialCompilerSeconds", "finalReleaseInventoryFrozen")
    print(json.dumps({field: result[field] for field in fields}))


if __name__ == "__main__":
    main()
