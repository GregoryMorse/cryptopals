"""Check source markers and reconcile exact axiom reports for the current Lean candidate."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re

from audit_mathematics_source_graph import TARGET as SOURCE_GRAPH, audit, normalize_lf, verify_receipt
from check_proof_coverage import without_comments
from forecast_mathematics_release_build import BENCH, ROOT, STATE, load
from inventory_mathematics_proofs import (
    BASELINE_COMMIT,
    STANDARD_AXIOMS,
    TARGET as INVENTORY,
    baseline_blobs,
    collect,
    exact_names,
    fingerprint,
)


TARGET = BENCH / "mathematics-candidate-integrity.json"
BASELINE_RECEIPT = "docs/benchmarks/mathematics-first-proofs.json"
ARCHIVE_AUXILIARY_PATHS = {
    "lean/lakefile.toml", "lean/lake-manifest.json", "lean/lean-toolchain",
    "scripts/check_mathematical_proofs.py", "scripts/build_lean_serial.py",
    "scripts/check_proof_coverage.py", "scripts/_common.py",
}
SOURCE_MARKERS = (
    "sorry", "admit", "axiom", "native_decide", "sorryAx", "ofReduceBool",
)
MARKER = re.compile(r"(?<![\w'])(?:" + "|".join(SOURCE_MARKERS) + r")(?![\w'])")


def check_source_markers(pins):
    scanned = 0
    literal_candidates = 0
    violations = []
    for source, pin in pins.items():
        if not source.endswith(".lean"):
            continue
        raw = normalize_lf((ROOT / source).read_bytes())
        assert sha256(raw).hexdigest() == pin["sha256Lf"], source
        text = raw.decode("utf-8")
        scanned += 1
        if not MARKER.search(text):
            continue
        literal_candidates += 1
        # Retain strings, including possible interpolation terms, for the strict marker scan.
        masked = without_comments(text, mask_strings=False)
        for found in MARKER.finditer(masked):
            line = masked.count("\n", 0, found.start()) + 1
            violations.append((source, line, found.group()))
    assert not violations, violations
    return {"leanFilesScanned": scanned, "filesWithRawMatches": literal_candidates, "violations": violations}


def mixed_newline_layout(raw):
    endings = [line.endswith(b"\r") for line in raw.split(b"\n")[:-1]]
    assert any(endings) and not all(endings)
    default = sum(endings) > len(endings) // 2
    return {"defaultCRLF": default, "exceptions": [i for i, crlf in enumerate(endings) if crlf != default]}


def apply_newline_layout(lf, layout):
    lines = lf.split(b"\n")
    default = layout["defaultCRLF"]
    exceptions = layout["exceptions"]
    assert isinstance(default, bool)
    assert exceptions == sorted(set(exceptions))
    assert all(isinstance(index, int) and 0 <= index < len(lines) - 1 for index in exceptions)
    alternate = set(exceptions)
    return b"".join(
        line + (b"\r\n" if default != (index in alternate) else b"\n")
        for index, line in enumerate(lines[:-1])
    ) + lines[-1]


def verify_published_pins(archived, pins, retained_layouts):
    archived_pins = archived["sourceSha256"]
    lean_paths = {
        path for path in archived_pins if path.startswith("lean/") and path.endswith(".lean")
    }
    assert len(lean_paths) == archived["localDependencyModules"]
    assert lean_paths <= pins.keys() and archived_pins.keys() - lean_paths == ARCHIVE_AUXILIARY_PATHS
    archive_pins = {}
    layouts = {}
    for path, raw in baseline_blobs(sorted(archived_pins)):
        lf = normalize_lf(raw)
        lf_hash = sha256(lf).hexdigest()
        historical_line_forms = {sha256(raw).hexdigest(), lf_hash, sha256(lf.replace(b"\n", b"\r\n")).hexdigest()}
        expected = archived_pins[path]
        if expected not in historical_line_forms:
            assert path in lean_paths, path
            layout = retained_layouts.get(path)
            if layout is None:
                checkout = (ROOT / path).read_bytes()
                assert sha256(checkout).hexdigest() == expected and normalize_lf(checkout) == lf, path
                layout = mixed_newline_layout(checkout)
            assert sha256(apply_newline_layout(lf, layout)).hexdigest() == expected, path
            layouts[path] = layout
        if path in lean_paths:
            assert pins[path]["sha256Lf"] == lf_hash, path
        archive_pins[path] = lf_hash
    assert retained_layouts.keys() <= layouts.keys()
    return archive_pins, lean_paths, layouts


def reconcile(lean):
    inventory_bytes = INVENTORY.read_bytes()
    source_graph_bytes = SOURCE_GRAPH.read_bytes()
    inventory, current, _, historical, _ = collect()
    assert inventory == json.loads(inventory_bytes)
    source_graph, pins, _, _, _, _ = audit(lean)
    verify_receipt(source_graph)
    assert source_graph["candidateInventorySha256"] == sha256(inventory_bytes).hexdigest()
    scanned = check_source_markers(pins)
    assert scanned["leanFilesScanned"] == source_graph["serialModules"]

    _, archived_bytes = next(baseline_blobs([BASELINE_RECEIPT]))
    archived = json.loads(archived_bytes)
    declared = exact_names(archived["theoremNames"], BASELINE_RECEIPT)
    assert archived["passed"] and archived["lakeFreshnessChecked"]
    assert archived["theorems"] == len(declared) == inventory["publishedCombinedBaseline"]
    assert declared == archived["axiomDependencies"].keys() == historical.keys()
    retained_layouts = load(TARGET)["publishedMixedNewlineLayouts"] if TARGET.is_file() else {}
    archive_pins, archived_lean_paths, layouts = verify_published_pins(archived, pins, retained_layouts)

    expected = {}
    for name, axioms in archived["axiomDependencies"].items():
        assert isinstance(axioms, list) and set(axioms) <= STANDARD_AXIOMS, name
        owner = historical[name]
        assert set(owner.values()) <= archived_lean_paths, name
        expected[name] = {"axioms": sorted(set(axioms)), "publishedOwner": owner}
    for name, evidence in current.items():
        record = expected.setdefault(name, {"axioms": evidence["axioms"]})
        assert record["axioms"] == evidence["axioms"], name
        record["currentAudits"] = evidence["audits"]
        if "declarationSource" in evidence:
            record["declarationSource"] = evidence["declarationSource"]
    assert len(expected) == source_graph["candidateNameCount"] == inventory["distinctCandidateNamesIncludingHistoricalBaseline"]

    protected = load(STATE)["protectedSourceSha256"]
    for source, digest in protected.items():
        assert source not in pins and sha256((ROOT / source).read_bytes()).hexdigest() == digest
    assert INVENTORY.read_bytes() == inventory_bytes and SOURCE_GRAPH.read_bytes() == source_graph_bytes

    shared = len(current.keys() & declared)
    return {
        "passed": True,
        "pureMathematicsOnly": True,
        "scope": "Candidate Lean marker scan and exact retained axiom reconciliation.",
        "toolchain": source_graph["toolchain"],
        "candidateInventorySha256": sha256(inventory_bytes).hexdigest(),
        "candidateSourceGraphReceiptSha256": sha256(source_graph_bytes).hexdigest(),
        "candidateNameCount": len(expected),
        "sourceMarkerScan": scanned,
        "sourceMarkers": list(SOURCE_MARKERS),
        "currentAuditNames": len(current),
        "publishedBaselineCommit": BASELINE_COMMIT,
        "publishedBaselineReceipt": BASELINE_RECEIPT,
        "publishedBaselineReceiptSha256": sha256(archived_bytes).hexdigest(),
        "publishedBaselineNames": len(declared),
        "baselineNamesWithCurrentAudit": shared,
        "baselineNamesWithoutCurrentAudit": len(declared) - shared,
        "publishedBaselineLeanPinsMatched": len(archived_lean_paths),
        "publishedBaselineArchivePinsMatched": len(archive_pins),
        "publishedBaselineArchivePinsSha256": fingerprint(archive_pins),
        "publishedMixedNewlineLayouts": layouts,
        "allowedAxioms": sorted(STANDARD_AXIOMS),
        "expectedAxiomSetSizes": dict(sorted(Counter(str(len(row["axioms"])) for row in expected.values()).items())),
        "expectedAxiomEvidenceSha256": fingerprint(expected),
        "protectedHashesMatched": len(protected),
        "freshCombinedSourceBuild": False,
        "freshCombinedExactNameAudit": False,
        "allStatementPremisesReconciled": False,
        "completeF25": False,
        "completeGoal": False,
    }, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("record", "verify", "export"))
    parser.add_argument("--lean", type=Path)
    args = parser.parse_args()
    result, expected = reconcile(args.lean)
    if args.mode == "export":
        print(json.dumps({"receipt": result, "expectedDeclarations": expected}, sort_keys=True))
        return
    if args.mode == "record":
        TARGET.write_bytes((json.dumps(result, indent=2) + "\n").replace("\n", "\r\n").encode("utf-8"))
    else:
        assert result == load(TARGET), "Candidate proof-integrity evidence changed."
    fields = ("passed", "candidateNameCount", "sourceMarkerScan", "publishedBaselineLeanPinsMatched",
              "baselineNamesWithoutCurrentAudit", "freshCombinedExactNameAudit")
    print(json.dumps({field: result[field] for field in fields}))


if __name__ == "__main__":
    main()
