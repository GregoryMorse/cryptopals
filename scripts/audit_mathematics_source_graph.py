"""Check the candidate Lean source pins and dependency order with Lean's header parser."""

import argparse
from collections import Counter
from functools import cache
from graphlib import TopologicalSorter
from hashlib import new, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib

from build_lean_serial import source_path
from inventory_mathematics_proofs import (
    BASELINE_COMMIT,
    TARGET as INVENTORY,
    baseline_blobs,
    collect as collect_inventory,
    fingerprint,
)
from forecast_mathematics_release_build import BENCH, LEAN, ROOT, STATE, load, relative


TARGET = BENCH / "mathematics-candidate-source-graph.json"
INSPECTOR = ROOT / "scripts/InspectLeanImports.lean"
CONFIGS = [LEAN / name for name in ("lean-toolchain", "lake-manifest.json", "lakefile.toml")]
LEAN_MEMORY_MIB = 2048


def git(*arguments):
    return subprocess.check_output(["git", *arguments], cwd=ROOT)


def normalize_lf(raw):
    return raw.replace(b"\r\n", b"\n")


def git_blob_id(raw, object_format):
    header = f"blob {len(raw)}\0".encode("ascii")
    return new(object_format, header + raw).hexdigest()


def committed_lean_files(tree):
    entries = {}
    for row in git("ls-tree", "-rz", tree, "--", "lean").split(b"\0"):
        if row:
            metadata, path = row.split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split()
            if kind == "blob" and mode in {"100644", "100755"}:
                entries[path.decode("utf-8")] = object_id
    return entries


def toolchain_path(pin, override):
    executable = "lean.exe" if os.name == "nt" else "lean"
    elan = Path(os.environ.get("ELAN_HOME", Path.home() / ".elan"))
    toolchain = pin.replace("/", "--").replace(":", "---")
    path = override or elan / "toolchains" / toolchain / "bin" / executable
    path = path.resolve(strict=True)
    actual = subprocess.check_output([str(path), "--version"], encoding="utf-8")
    assert actual.startswith(f"Lean (version {pin.rsplit(':', 1)[1].removeprefix('v')},"), actual
    return path


def inspect_headers(executable, files):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".json", delete=False) as request:
        json.dump(files, request)
        request_path = Path(request.name)
    try:
        result = subprocess.run(
            [str(executable), "-M", str(LEAN_MEMORY_MIB), "--run", str(INSPECTOR), str(request_path)],
            cwd=ROOT, env=dict(os.environ, LEAN_PATH="", LEAN_NUM_THREADS="1"),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, encoding="utf-8",
        )
        if result.returncode or result.stderr:
            raise RuntimeError(result.stdout + result.stderr)
        headers = json.loads(result.stdout)
        assert len(headers) == len(files)
        return headers
    finally:
        request_path.unlink()


def audit(lean_override):
    inventory_bytes = INVENTORY.read_bytes()
    summary, names, receipt_pins, historical, draft_order = collect_inventory()
    assert summary == json.loads(inventory_bytes), "Candidate inventory must match its receipt."
    protected = {path.casefold() for path in load(STATE)["protectedSourceSha256"]}
    head = git("rev-parse", "HEAD").decode().strip()
    committed = committed_lean_files(head)
    object_format = git("rev-parse", "--show-object-format").decode().strip()
    executable = toolchain_path(summary["toolchain"], lean_override)
    records = {}

    def current_source(path):
        assert path.casefold() not in protected and path in committed, path
        actual = (ROOT / path).resolve(strict=True)
        assert actual.is_relative_to(LEAN) and relative(actual) == path, path
        return actual

    def pin_source(path):
        if path not in records:
            raw = current_source(path).read_bytes()
            lf = normalize_lf(raw)
            object_id = committed[path]
            raw_match = git_blob_id(raw, object_format) == object_id
            assert raw_match or git_blob_id(lf, object_format) == object_id, (
                path, "Current source differs from its committed blob after LF normalization.",
            )
            record = {
                "gitBlob": object_id,
                "sha256Lf": sha256(lf).hexdigest(),
                "checkoutMatchesGitBlob": raw_match,
                "checkoutSha256": sha256(raw).hexdigest(),
            }
            if path in receipt_pins:
                assert record["sha256Lf"] == receipt_pins[path]["sha256Lf"], path
            records[path] = record
        return records[path]

    for path in CONFIGS:
        pin_source(relative(path))
    inspector_hash = sha256(INSPECTOR.read_bytes()).hexdigest()
    manifest = load(LEAN / "lake-manifest.json")
    packages = LEAN / manifest["packagesDir"]
    external_roots = {
        package["name"]: (packages / package["name"] / (package.get("subDir") or "")).resolve(strict=True)
        for package in manifest["packages"]
    }
    assert all(root.is_relative_to(packages) for root in external_roots.values())
    core = executable.parent.parent / "src/lean"
    external_roots.update({"Lean toolchain": core, "Lake toolchain": core / "lake"})
    config = tomllib.loads((LEAN / "lakefile.toml").read_text(encoding="utf-8"))
    needs = {library["name"]: library.get("needs", []) for library in config["lean_lib"]}
    assert all(library.get("srcDir", ".") == "." for library in config["lean_lib"])
    assert not config.get("srcDir") or config["srcDir"] == "."

    @cache
    def resolve_module(module):
        assert re.fullmatch(r"[\w']+(?:\.[\w']+)*", module), module
        path = source_path(module)
        if path.is_file():
            current_source(relative(path))
            return None
        suffix = path.relative_to(LEAN)
        providers = [package for package, root in external_roots.items() if (root / suffix).is_file()]
        assert len(providers) == 1, (module, providers)
        return providers[0]

    # Start at the actual candidate roots and discover all reachable project imports.
    candidate_paths = set(receipt_pins)
    candidate_paths.update(path for owner in historical.values() for path in owner.values())
    roots = {path[5:-5].replace("/", ".") for path in candidate_paths}
    pending = sorted(roots)
    graph = {}
    headers_by_module = {}
    external_imports = {}
    needs_edges = 0
    while pending:
        paths = [relative(source_path(module)) for module in pending]
        for path in paths:
            pin_source(path)
        headers = inspect_headers(executable, paths)
        new_modules = set()
        for module, header in zip(pending, headers, strict=True):
            local = set()
            for entry in header["imports"]:
                imported = entry["module"]
                provider = resolve_module(imported)
                if provider is None:
                    local.add(imported)
                else:
                    external_imports[imported] = provider
            for target in needs.get(module, []):
                assert resolve_module(target) is None, (module, target)
                if target not in local:
                    needs_edges += 1
                    local.add(target)
            graph[module] = sorted(local)
            headers_by_module[module] = header
            new_modules.update(local)
        pending = sorted(new_modules - graph.keys())

    order = list(TopologicalSorter(dict(sorted(graph.items()))).static_order())
    indices = {module: index for index, module in enumerate(order)}
    assert set(order) == set(graph) and len(order) == len(graph)
    assert all(indices[dependency] < indices[module] for module, imports in graph.items() for dependency in imports)
    assert roots <= graph.keys()
    assert len(names.keys() | historical.keys()) == summary["distinctCandidateNamesIncludingHistoricalBaseline"]
    baseline = {}
    for path, old in baseline_blobs(summary["publishedBaselineDirectFilesWithoutCurrentPin"]):
        current = pin_source(path)
        historical_lf = sha256(normalize_lf(old)).hexdigest()
        assert current["sha256Lf"] == historical_lf, path
        baseline[path] = {
            "baselineSha256Lf": historical_lf,
            "checkoutMatchesBaselineBytes": current["checkoutSha256"] == sha256(old).hexdigest(),
        }
    assert sha256(INSPECTOR.read_bytes()).hexdigest() == inspector_hash
    assert INVENTORY.read_bytes() == inventory_bytes
    assert git("rev-parse", "HEAD").decode().strip() == head
    for path, record in records.items():
        assert sha256(current_source(path).read_bytes()).hexdigest() == record["checkoutSha256"], path

    import_modes = Counter()
    for header in headers_by_module.values():
        import_modes["implicit"] += len(header["imports"]) - header["explicitImportCount"]
        for entry in header["imports"]:
            import_modes["all"] += entry["importAll"]
            import_modes["exported"] += entry["isExported"]
            import_modes["meta"] += entry["isMeta"]
    canonical_records = {
        path: {field: record[field] for field in ("gitBlob", "sha256Lf")}
        for path, record in records.items()
    }
    result = {
        "passed": True,
        "pureMathematicsOnly": True,
        "scope": "Current candidate project Lean headers and Git-backed source pins.",
        "toolchain": summary["toolchain"],
        "leanHeaderParserMemoryMiB": LEAN_MEMORY_MIB,
        "candidateInventorySha256": sha256(inventory_bytes).hexdigest(),
        "inspectorSha256Lf": sha256(normalize_lf(INSPECTOR.read_bytes())).hexdigest(),
        "buildConfigurationSha256Lf": {relative(path): records[relative(path)]["sha256Lf"] for path in CONFIGS},
        "publishedBaselineCommit": BASELINE_COMMIT,
        "historicalDirectFilesMatched": len(baseline),
        "historicalDirectFilesMatchingRawBytes": sum(row["checkoutMatchesBaselineBytes"] for row in baseline.values()),
        "historicalDirectFilesMatchingLf": len(baseline),
        "historicalDirectSourcePinsSha256": fingerprint(
            {path: row["baselineSha256Lf"] for path, row in baseline.items()}
        ),
        "candidateNameCount": summary["distinctCandidateNamesIncludingHistoricalBaseline"],
        "directModules": len(roots),
        "serialModules": len(order),
        "gitBackedLeanFilesAndConfiguration": len(canonical_records),
        "projectLocalDependencyEdges": sum(map(len, graph.values())),
        "additionalLakeNeedsEdges": needs_edges,
        "directExternalModulesByProvider": dict(sorted(Counter(external_imports.values()).items())),
        "parsedImportCounts": dict(sorted(import_modes.items())),
        "modulesAddedToDraft": sorted(graph.keys() - set(draft_order)),
        "modulesRemovedFromDraft": sorted(set(draft_order) - graph.keys()),
        "sourceAndGitPinsSha256": fingerprint(canonical_records),
        "importHeadersSha256": fingerprint(headers_by_module),
        "projectGraphSha256": fingerprint(graph),
        "serialOrderSha256": fingerprint(order),
        "matchesDraftProjectEdges": fingerprint(graph) == summary["provisionalSourceGraph"]["graphSha256"],
        "matchesDraftSerialOrder": fingerprint(order) == summary["provisionalSourceGraph"]["serialOrderSha256"],
        "freshCombinedSourceBuild": False,
        "finalReleaseInventoryFrozen": False,
        "completeF24": False,
        "completeGoal": False,
    }
    return result, canonical_records, baseline, headers_by_module, graph, order


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("record", "verify", "export"))
    parser.add_argument("--lean", type=Path)
    args = parser.parse_args()
    result, pins, baseline, headers, graph, order = audit(args.lean)
    if args.mode == "export":
        print(json.dumps({
            "receipt": result, "sourcePins": pins, "historicalPins": baseline,
            "headers": headers, "projectGraph": graph, "serialOrder": order,
        }, sort_keys=True))
        return
    if args.mode == "record":
        TARGET.write_bytes((json.dumps(result, indent=2) + "\n").replace("\n", "\r\n").encode("utf-8"))
    else:
        verify_receipt(result)
    fields = ("passed", "historicalDirectFilesMatched", "candidateNameCount", "serialModules",
              "projectLocalDependencyEdges", "modulesAddedToDraft", "modulesRemovedFromDraft")
    print(json.dumps({field: result[field] for field in fields}))


def verify_receipt(result):
    recorded = load(TARGET)
    raw_match_field = "historicalDirectFilesMatchingRawBytes"
    assert 0 <= recorded[raw_match_field] <= recorded["historicalDirectFilesMatched"]
    recorded[raw_match_field] = result[raw_match_field]
    assert recorded == result, "The source graph differs from the checked candidate receipt."


if __name__ == "__main__":
    main()
