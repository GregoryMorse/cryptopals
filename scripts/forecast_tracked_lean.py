"""Reproduce the tracked Lean module graph and a deduplicated planning estimate.

Run from a full Git checkout with the pinned compiler and packages installed.
No object file, cached build status or uncommitted proof is used as evidence.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
import tomllib
from collections import Counter
from functools import cache
from graphlib import TopologicalSorter
from hashlib import sha256
from statistics import median_high

from audit_mathematics_source_graph import (
    BENCH,
    CONFIGS,
    INSPECTOR,
    LEAN,
    ROOT,
    committed_lean_files,
    fingerprint,
    git,
    git_blob_id,
    inspect_headers,
    normalize_lf,
    relative,
    source_path,
    toolchain_path,
)
from check_proof_coverage import (
    DEFAULT_BATCH_SIZE,
    PRINT,
    THEOREM,
    Declaration,
    batches,
    model_namespace,
    reject_unproved_markers,
    without_comments,
)

HISTORY = "13b1bb158ac0bfaf1cfd972e6568336d0b77421c"
TARGET = BENCH / "tracked-lean-build-forecast.json"
CONFIG_FILES = [relative(p) for p in CONFIGS]


def check(condition, message):
    if not condition:
        raise ValueError(message)


def module_file(name):
    return relative(source_path(name))


def dependency_graph(exe, paths, config, manifest):
    packages = (LEAN / manifest["packagesDir"]).resolve(strict=True)
    roots = {
        row["name"]: (packages / row["name"] / (row.get("subDir") or "")).resolve(
            strict=True
        )
        for row in manifest["packages"]
    }
    check(
        all(root.is_relative_to(packages) for root in roots.values()),
        "Package outside checkout",
    )
    core = exe.parent.parent / "src/lean"
    roots.update({"Lean toolchain": core, "Lake toolchain": core / "lake"})
    registered = {lib["name"]: lib.get("needs", []) for lib in config["lean_lib"]}
    check(len(registered) == len(config["lean_lib"]), "Duplicate Lake library")
    check(
        config.get("srcDir", ".") == "."
        and all(lib.get("srcDir", ".") == "." for lib in config["lean_lib"]),
        "Unexpected Lake source root",
    )
    check(not registered.keys() - paths.keys(), "Lake includes a missing file")
    check(
        set(config["defaultTargets"]) <= registered.keys(),
        "Unregistered default target",
    )

    @cache
    def resolve_external(name):
        check(re.fullmatch(r"[\w']+(?:\.[\w']+)*", name), f"Invalid import {name}")
        local = source_path(name)
        check(not local.exists(), f"Untracked or incorrectly cased import {name}")
        suffix = local.relative_to(LEAN)
        choices = [key for key, root in roots.items() if (root / suffix).is_file()]
        check(len(choices) == 1, f"Ambiguous or missing import {name}: {choices}")
        return choices[0]

    graph, external, headers = {}, {}, {}
    extra = 0
    names = sorted(paths)
    for i in range(0, len(names), 2048):
        batch = names[i : i + 2048]
        inspected = inspect_headers(exe, [paths[name] for name in batch])
        for name, header in zip(batch, inspected, strict=True):
            headers[name] = header
            imports = {entry["module"] for entry in header["imports"]}
            for target in imports:
                if target not in paths:
                    external[target] = resolve_external(target)
            needs = set(registered.get(name, []))
            check(
                all(dep in paths for dep in needs),
                f"Missing Lake prerequisite for {name}",
            )
            extra += len(needs - imports)
            graph[name] = sorted({dep for dep in imports if dep in paths} | needs)
        print(f"Lean headers {len(graph)}/{len(names)}", flush=True)
    order = list(TopologicalSorter(graph).static_order())
    check(
        len(order) == len(names) and set(order) == set(names), "Incomplete build order"
    )
    index = {name: i for i, name in enumerate(order)}
    check(
        all(index[d] < index[m] for m, ds in graph.items() for d in ds),
        "Bad build order",
    )
    info = {
        "registered": len(registered),
        "defaultTargets": len(config["defaultTargets"]),
        "missingRegistrations": sorted(paths.keys() - registered.keys()),
        "modules": len(order),
        "projectEdges": sum(map(len, graph.values())),
        "lakeNeedsEdgesBeyondImports": extra,
        "distinctExternalModulesByProvider": dict(
            sorted(Counter(external.values()).items())
        ),
        "headerSha256": fingerprint(headers),
        "graphSha256": fingerprint(graph),
        "serialOrderSha256": fingerprint(order),
    }
    return graph, order, info


def closure(graph, roots):
    visited = set()
    todo = list(roots)
    while todo:
        current = todo.pop()
        if current not in visited:
            todo.extend(graph[current])
            visited.add(current)
    return visited


def proof_inventory(paths):
    declarations, static_names = {}, []
    for module, path in paths.items():
        code = without_comments((ROOT / path).read_text(encoding="utf-8"))
        reject_unproved_markers(path, code)
        if "." in module:
            continue
        if module.startswith("Audit"):
            static_names.extend(PRINT.findall(code))
        names = THEOREM.findall(code)
        if names:
            namespace = model_namespace(code, path)
            for name in names:
                qualified = f"{namespace}.{name}"
                check(qualified not in declarations, f"Duplicate name {qualified}")
                declarations[qualified] = module
    static = set(static_names)
    declared = [Declaration(module, name) for name, module in declarations.items()]
    generated = batches(declared, static, DEFAULT_BATCH_SIZE)
    generated_modules = {item.module for batch in generated for item in batch}
    check(
        sum(map(len, generated)) == len(declarations.keys() - static),
        "Generated audit coverage",
    )
    return generated_modules, {
        "publicNamesAtProjectRoot": len(declarations),
        "declarationsSha256": fingerprint(declarations),
        "distinctStaticQueries": len(static),
        "repeatedStaticQueries": len(static_names) - len(static),
        "staticQueriesOutsideScannedDeclarations": len(static - declarations.keys()),
        "requiringGeneratedQueries": len(declarations.keys() - static),
        "generatedBatchTargetSize": DEFAULT_BATCH_SIZE,
        "generatedBatches": len(generated),
        "generatedAuditImports": len(generated_modules),
        "staticQueriesSha256": fingerprint(sorted(static_names)),
    }


def sources():
    files = committed_lean_files("HEAD")
    paths = {
        path[5:-5].replace("/", "."): path for path in files if path.endswith(".lean")
    }
    check(len({name.casefold() for name in paths}) == len(paths), "Name case collision")
    check(
        all(module_file(name) == path for name, path in paths.items()),
        "Noncanonical source",
    )
    return files, paths


def pin_bytes(path, raw, expected, object_format):
    lf = normalize_lf(raw)
    check(
        git_blob_id(lf, object_format) == expected
        or git_blob_id(raw, object_format) == expected,
        f"Content differs from Git: {path}",
    )
    return {"gitBlob": expected, "sha256Lf": sha256(lf).hexdigest()}


def historical_pins(names, object_format):
    tree = committed_lean_files(HISTORY)
    paths = [module_file(name) for name in names] + CONFIG_FILES
    records = {}
    # Use one Git process for the historical files. A temporary input stream
    # avoids a deadlock between the request pipe and large source responses.
    with tempfile.TemporaryFile() as batch:
        for path in paths:
            batch.write((tree[path] + "\n").encode("ascii"))
        batch.seek(0)
        with subprocess.Popen(
            ["git", "cat-file", "--batch"],
            cwd=ROOT,
            stdin=batch,
            stdout=subprocess.PIPE,
        ) as proc:
            try:
                for path in paths:
                    oid, kind, size = proc.stdout.readline().decode("ascii").split()
                    check(
                        oid == tree[path] and kind == "blob",
                        f"Missing historical file {path}",
                    )
                    raw = proc.stdout.read(int(size))
                    check(
                        proc.stdout.read(1) == b"\n", f"Invalid Git response for {path}"
                    )
                    records[path] = pin_bytes(path, raw, oid, object_format)
            except BaseException:
                proc.kill()
                raise
            check(proc.wait() == 0, "Historical Git batch failed")
    return records


def timings(pins, object_format, toolchain):
    historical = git(
        "show", HISTORY + ":docs/benchmarks/mathematics-release-build-forecast.json"
    )
    graph = normalize_lf(
        git(
            "show", HISTORY + ":docs/benchmarks/mathematics-candidate-source-graph.json"
        )
    )
    old = json.loads(historical)
    check(
        old["candidateSourceGraphReceiptSha256"]
        in {sha256(raw).hexdigest() for raw in [graph, graph.replace(b"\n", b"\r\n")]},
        "Unmatched historical graph",
    )
    check(
        old["toolchain"] == toolchain == "leanprover/lean4:v4.35.0-rc3",
        "Toolchain changed",
    )
    then = historical_pins(old["serialOrder"], object_format)
    check(
        fingerprint(then) == json.loads(graph)["sourceAndGitPinsSha256"],
        "Historical sources differ",
    )
    selected = {}
    for module, row in old["selectedExactSourceTimings"].items():
        path = module_file(module)
        if pins.get(path) == then[path]:
            selected[module] = (row["seconds"], row["leanCapMiB"])
    historic_count = len(selected)
    receipts = {}
    for name in (
        "sea-cumulative-matching59",
        "curve-paired-admission59",
        "errata-domain",
    ):
        latest_path = BENCH / f"{name}-proofs.json"
        newest = normalize_lf(latest_path.read_bytes())
        proof = json.loads(newest)
        check(
            proof["toolchain"] == "Lean 4.35.0-rc3" and proof["passed"],
            "Invalid component receipt",
        )
        receipts[relative(latest_path)] = sha256(newest).hexdigest()
        (cap,) = [int(s[3:]) for s in proof["compilerOptions"] if s.startswith("-M ")]
        for module, run in proof["freshCompile"].items():
            path = module_file(module)
            if (
                run["exitCode"] == 0
                and pins.get(path, {}).get("sha256Lf") == proof["sourceSha256LF"][path]
            ):
                selected[module] = (run["seconds"], cap)
    update_path = BENCH / "paper-source-updates.json"
    newest = normalize_lf(update_path.read_bytes())
    proof = json.loads(newest)
    plan = proof["sourcePlan"]
    check(proof["passed"] and plan["toolchain"] == toolchain, "Invalid paper audit")
    receipts[relative(update_path)] = sha256(newest).hexdigest()
    rows = proof["execution"]["measurements"]["modules"]
    check(
        list(rows) == plan["buildOrder"] == list(plan["buildSourceBlobs"]),
        "Paper timings do not match the compiled modules",
    )
    for module, row in rows.items():
        path = module_file(module)
        if pins.get(path, {}).get("gitBlob") == plan["buildSourceBlobs"][module]:
            selected[module] = (row["seconds"], row["leanCapMiB"])
    check(
        all(seconds >= 0 and cap > 0 for seconds, cap in selected.values()),
        "Invalid timing",
    )
    evidence = {
        "historicalCommit": HISTORY,
        "historicalForecastSha256Lf": sha256(normalize_lf(historical)).hexdigest(),
        "historicalTrackedTargets": len(old["serialOrder"]),
        "historicalTimingsStillMatching": historic_count,
        "historicalTimingsDropped": len(old["selectedExactSourceTimings"])
        - historic_count,
        "recentReceiptsSha256Lf": receipts,
        "timingSha256": fingerprint(selected),
    }
    return selected, evidence


def estimates(modules, selected):
    measured = sorted(modules & selected.keys())
    samples = [selected[m][0] for m in measured]
    unknown = len(modules) - len(samples)
    # A single common replacement time makes estimates additive across any
    # partition, so subtracting overlaps charges each module exactly once.
    median = median_high(seconds for seconds, _ in selected.values())
    subtotal = round(sum(samples), 3)
    return {
        "modules": len(modules),
        "moduleSetSha256": fingerprint(sorted(modules)),
        "timed": len(measured),
        "untimed": unknown,
        "measuredTargetSeconds": subtotal,
        "timedWithLeanCapOver2048MiB": sum(selected[m][1] > 2048 for m in measured),
        "illustrativeSerialHours": round((subtotal + median * unknown) / 3600, 3),
    }


def current_pins(paths, files, object_format):
    return {
        path: pin_bytes(path, (ROOT / path).read_bytes(), files[path], object_format)
        for path in [*paths.values(), *CONFIG_FILES]
    }


def forecast():
    head = git("rev-parse", "HEAD").decode().strip()
    object_format = git("rev-parse", "--show-object-format").decode().strip()
    files, paths = sources()
    pins = current_pins(paths, files, object_format)
    pin = (LEAN / "lean-toolchain").read_text(encoding="utf-8").strip()
    exe = toolchain_path(pin, None)
    config = tomllib.loads((LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    manifest = json.loads((LEAN / "lake-manifest.json").read_bytes())
    graph, order, summary = dependency_graph(exe, paths, config, manifest)
    check(not summary["missingRegistrations"], "Missing Lake libraries")
    default = closure(graph, config["defaultTargets"])
    audit = {m for m in paths if m.startswith("Audit") and "." not in m}
    summary["staticAuditModules"] = len(audit)
    summary["outsideDefaultsAndStaticImports"] = len(
        paths.keys() - closure(graph, default | audit)
    )
    print("Checking declaration names and historical source pins", flush=True)
    generated, names = proof_inventory(paths)
    scheduled = closure(graph, default | audit | generated)
    summary["outsideDefaultsAndAllAuditImports"] = sorted(paths.keys() - scheduled)
    selected, provenance = timings(pins, object_format, pin)
    check(selected.keys() <= paths.keys(), "Timing outside candidate sources")
    focused = {
        "47-lower-bound": [
            "AuditPaddingRotationBudget47",
            "AuditPaddingRotationPrimes47",
            "AuditPaddingInitialRotation47",
            "AuditThreeUnitGap",
        ],
        "48-lower-bound": ["AuditPaddingBlindingUnitGap48", "AuditThreeUnitGap"],
        "66-numeric-domain": ["AuditFault66ScalarDomain"],
        "59-paired-and-capacity": [
            "AuditCurveCounterPairedOriginalComplexity",
            "AuditCurveEntryPairedComplexityFamily",
            "AuditSEACumulativeMatching59",
            "AuditCurvePairedReliability59",
        ],
    }
    groups = {name: closure(graph, roots) for name, roots in focused.items()}
    joined = set.union(*groups.values())
    check(joined <= default, "Reviewed audit dependency outside default build")
    result = {
        "scope": (
            "Planning estimate across all committed Lean sources, "
            "including auxiliary modules."
        ),
        "toolchain": pin,
        "inspectorSha256Lf": sha256(normalize_lf(INSPECTOR.read_bytes())).hexdigest(),
        "sourceAndGitPinsSha256": fingerprint(pins),
        "configurationSha256Lf": {p: pins[p]["sha256Lf"] for p in CONFIG_FILES},
        "graph": summary,
        "scanner": names,
        "timings": provenance,
        "commonMedianHighSeconds": median_high(
            seconds for seconds, _ in selected.values()
        ),
        "allTracked": estimates(set(order), selected),
        "defaultClosure": estimates(default, selected),
        "defaultAndAllAuditClosures": estimates(scheduled, selected),
        "outsideDefaults": estimates(paths.keys() - default, selected),
        "focusedRoots": focused,
        "focusedClosures": {
            name: estimates(modules, selected) for name, modules in groups.items()
        },
        "focusedUnion": estimates(joined, selected),
        "duplicateOccurrencesRemovedFromFocusedSum": sum(map(len, groups.values()))
        - len(joined),
        "limitations": [
            (
                "The scanner reports candidate root declarations and static "
                "queries, not checked proof results."
            ),
            (
                "Only the individual timed source must match. Dependency, "
                "compiler options and machine costs may differ."
            ),
            (
                "Untimed costs use a common median for illustration. This "
                "is neither a bound nor a measured ETA."
            ),
            (
                "The estimate excludes external builds, separate axiom "
                "queries, retries, Lake overhead and native tests."
            ),
            (
                "Lean caps are not measured physical memory. No clean "
                "combined build or frozen release is asserted."
            ),
        ],
        "freshCombinedSourceBuild": False,
        "finalReleaseInventoryFrozen": False,
        "completeF23T3": False,
    }
    check(git("rev-parse", "HEAD").decode().strip() == head, "HEAD changed")
    check(
        current_pins(paths, files, object_format) == pins,
        "Inputs changed during inspection",
    )
    return result, order


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("record", "verify"))
    args = parser.parse_args()
    result, _ = forecast()
    if args.mode == "record":
        TARGET.write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    else:
        check(
            result == json.loads(TARGET.read_bytes()),
            "Tracked graph or estimate changed",
        )
    print(json.dumps(result["allTracked"], indent=2))


if __name__ == "__main__":
    main()
