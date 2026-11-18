"""Reconcile current exact-name audit receipts and their pinned Lean sources."""

import argparse
import ast
from collections import defaultdict
from functools import cache
from hashlib import sha256
from io import BytesIO
import json
import re
import subprocess

from forecast_mathematics_release_build import (
    BENCH,
    LEAN,
    PLAN,
    ROOT,
    ROOT_RECEIPTS,
    STATE,
    build_graph,
    load,
    proof_layers,
    registered_receipts,
    relative,
)


TARGET = BENCH / "mathematics-candidate-inventory.json"
BASELINE_COMMIT = "558723326fba4f6851232fc377ddb4c938544268"
BASELINE_CHECKER = "scripts/check_mathematical_proofs.py"
STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
SOURCE_PIN_FIELDS = ("sourceSha256", "sourceSha256Lf", "prerequisiteSourceSha256")


def fingerprint(records):
    return sha256(json.dumps(records, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def exact_names(value, evidence):
    assert isinstance(value, list), evidence
    assert all(isinstance(name, str) and name and not any(c.isspace() for c in name)
               for name in value), evidence
    result = set(value)
    assert len(result) == len(value), evidence
    return result


def baseline_blobs(paths):
    requests = "".join(f"{BASELINE_COMMIT}:{path}\n" for path in paths).encode()
    result = BytesIO(subprocess.check_output(
        ["git", "cat-file", "--batch"], input=requests, cwd=ROOT,
    ))
    for path in paths:
        header = result.readline().split()
        assert len(header) == 3 and header[1] == b"blob", path
        raw = result.read(int(header[2]))
        assert result.read(1) == b"\n", path
        yield path, raw
    assert not result.read()


def published_names(count, protected):
    _, checker = next(baseline_blobs([BASELINE_CHECKER]))
    assignments = [
        node.value for node in ast.parse(checker.decode("utf-8")).body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "MODULES" for target in node.targets)
    ]
    assert len(assignments) == 1
    modules = ast.literal_eval(assignments[0])
    assert len(modules) == len(set(modules))
    assert all(re.fullmatch(r"[\w.]+", module) for module in modules)
    sources = [f"lean/{module.replace('.', '/')}.lean" for module in modules]
    audits = [f"lean/Audit{module.replace('.', '/')}.lean" for module in modules]
    assert not {path.casefold() for path in sources + audits}.intersection(protected)
    names = {}
    for module, source, (audit, raw) in zip(modules, sources, baseline_blobs(audits), strict=True):
        declarations = re.findall(r"^#print axioms (\S+)\r?$", raw.decode("utf-8"), re.M)
        declared = exact_names(declarations, audit)
        assert declared and names.keys().isdisjoint(declared), audit
        assert all(name.startswith(f"Cryptopals.{module}.") for name in declared), audit
        for name in sorted(declared):
            names[name] = {"declarationSource": source, "auditSource": audit}
    assert len(names) == count, "The historical checker inventory does not match the published count."
    return names


def collect():
    plan = load(PLAN)
    papers = load(BENCH / ROOT_RECEIPTS[0])
    challenges = load(BENCH / ROOT_RECEIPTS[1])
    assert papers["passed"] and papers["allRequiredPaperSubsetsAccepted"] and challenges["passed"]
    accepted = [row for row in challenges["rows"] if row["mathematicalDispositionAccepted"]]
    assert [row["challenge"] for row in accepted] == challenges["acceptedChallengeIds"]
    assert challenges["acceptedChallengeIds"] == plan["acceptedChallengeIds"]
    toolchain = (LEAN / "lean-toolchain").read_text(encoding="utf-8").strip()
    assert toolchain == "leanprover/lean4:v4.35.0-rc3"
    protected_paths = set(load(STATE)["protectedSourceSha256"])
    protected = {source.casefold() for source in protected_paths}
    tracked = set(subprocess.check_output(
        ["git", "ls-files", "-z", "--", "lean"], cwd=ROOT,
    ).decode("utf-8").split("\0"))
    paths = set(registered_receipts(plan))
    challenge_audits = {}
    for row in accepted:
        receipt_path = (ROOT / row["proofReceipt"]).resolve(strict=True)
        assert receipt_path.parent == BENCH and receipt_path.suffix == ".json"
        assert sha256(receipt_path.read_bytes()).hexdigest() == row["proofReceiptSha256"]
        paths.add(receipt_path)
        challenge_audits[row["challenge"]] = relative(receipt_path)

    @cache
    def source_hashes(source):
        assert source in tracked and source.casefold() not in protected, source
        path = (ROOT / source).resolve(strict=True)
        assert path.is_relative_to(LEAN) and relative(path) == source, source
        raw = path.read_bytes()
        return sha256(raw).hexdigest(), sha256(raw.replace(b"\r\n", b"\n")).hexdigest()

    names = {}
    references = defaultdict(list)
    sources = {}
    receipt_pins = {}
    audit_layers = {}
    for path in sorted(paths - {TARGET}):
        assert path.resolve(strict=True).parent == BENCH
        raw = path.read_bytes()
        receipt = json.loads(raw)
        if not receipt.get("passed") or not receipt.get("pureMathematicsOnly"):
            continue
        location = relative(path)
        if location in plan["reusedEvidenceSha256"]:
            assert sha256(raw).hexdigest() == plan["reusedEvidenceSha256"][location], location
        used = False
        for index, layer in enumerate(proof_layers(receipt)):
            label = location if index == 0 else location + "#freshArithmeticAudit"
            assert layer.get("toolchain", toolchain) == toolchain, label
            declared = exact_names(layer.get("theoremNames", []), label)
            pinned_sources = set()
            for field in SOURCE_PIN_FIELDS:
                for source, expected in layer.get(field, {}).items():
                    if not (source.startswith("lean/") and source.endswith(".lean")):
                        continue
                    raw_hash, lf_hash = source_hashes(source)
                    if field == "sourceSha256Lf":
                        assert expected == lf_hash, (label, source, field)
                    else:
                        assert expected in (raw_hash, lf_hash), (label, source, field)
                    pinned_sources.add(source)
                    record = sources.setdefault(source, {"sha256Lf": lf_hash, "pinEvidence": []})
                    record["pinEvidence"].append([label, field, expected])
            axioms = layer.get("axiomDependencies")
            used |= bool(pinned_sources or declared)
            if axioms is None:
                for name in sorted(declared):
                    references[name].append(label)
                continue
            assert pinned_sources and declared == set(axioms), label
            assert layer.get("checkedExactNames", len(declared)) == len(declared), label
            audit_layers[label] = {"exactNames": len(declared), "pinnedLeanSources": len(pinned_sources)}
            for name, dependencies in axioms.items():
                assert isinstance(dependencies, list) and set(dependencies) <= STANDARD_AXIOMS, (label, name)
                standard = sorted(set(dependencies))
                record = names.setdefault(name, {"axioms": standard, "audits": []})
                assert standard == record["axioms"], (label, name, "Conflicting axiom report")
                record["audits"].append(label)
        if used:
            receipt_pins[location] = sha256(raw).hexdigest()

    assert references.keys() <= names.keys(), "A name reference has no selected exact-name audit"
    for name, evidence in references.items():
        names[name]["references"] = evidence

    owner_count = 0
    for bundle in papers["resultBundles"]:
        for entry in bundle["exactDeclarations"]:
            name, source = entry["name"], entry["source"]
            assert source in sources and entry["sourceSha256"] in source_hashes(source), (name, source)
            record = names[name]
            if "declarationSource" in record:
                assert record["declarationSource"] == source, name
            else:
                record["declarationSource"] = source
                owner_count += 1

    challenge_name_refs = 0
    supplemental_audits = {}
    for row in accepted:
        challenge = row["challenge"]
        primary = challenge_audits[challenge]
        selected = exact_names(row["exactTheoremNames"], primary)
        assert selected <= names.keys(), (challenge, selected - names.keys())
        assert primary in audit_layers, (challenge, primary)
        challenge_name_refs += len(selected)
        for name in sorted(selected):
            record = names[name]
            record.setdefault("acceptedChallengeRows", []).append(challenge)
            if primary not in record["audits"]:
                supplemental_audits.setdefault(challenge, {})[name] = record["audits"]

    historical = published_names(papers["publishedCombinedBaseline"], protected)
    overlap = names.keys() & historical.keys()
    for name in overlap:
        source = names[name].get("declarationSource")
        assert source is None or source == historical[name]["declarationSource"], name
    historical_sources = {source for record in historical.values() for source in record.values()}
    assert historical_sources <= tracked, sorted(historical_sources - tracked)
    names_by_audit = defaultdict(set)
    for name, record in historical.items():
        names_by_audit[record["auditSource"]].add(name)
    for audit, expected in names_by_audit.items():
        path = (ROOT / audit).resolve(strict=True)
        assert relative(path) == audit and audit.casefold() not in protected, audit
        current = set(re.findall(r"^#print axioms (\S+)$", path.read_text(encoding="utf-8"), re.M))
        assert expected <= current, (audit, sorted(expected - current))
    missing_pins = sorted(historical_sources - sources.keys())
    historical_only = historical.keys() - names.keys()
    candidate_roots = {source[5:-5].replace("/", ".") for source in historical_sources | sources.keys()}
    graph_order, graph = build_graph(candidate_roots, papers["importGraph"], protected_paths)
    name_claims = sum(row["exactNames"] for row in audit_layers.values())
    summary = {
        "passed": True,
        "pureMathematicsOnly": True,
        "scope": "Provisional inventory from current exact-name audit receipts and checked Lean source pins.",
        "toolchain": toolchain,
        "receiptSha256": receipt_pins,
        "auditLayers": audit_layers,
        "distinctAuditedNames": len(names),
        "auditNameClaims": name_claims,
        "overlappingAuditNameClaims": name_claims - len(names),
        "pinnedTrackedLeanSources": len(sources),
        "namesWithExplicitDeclarationSource": owner_count,
        "namesWithoutExplicitDeclarationSource": len(names) - owner_count,
        "acceptedChallengeRows": len(accepted),
        "acceptedChallengeNameReferences": challenge_name_refs,
        "supplementalAuditEvidenceByChallenge": {
            str(challenge): entries for challenge, entries in supplemental_audits.items()
        },
        "openChallengeIds": challenges["remainingChallengeIds"],
        "nameProvenanceSha256": fingerprint(names),
        "sourcePinProvenanceSha256": fingerprint(sources),
        "publishedCombinedBaseline": papers["publishedCombinedBaseline"],
        "publishedBaselineCommit": BASELINE_COMMIT,
        "publishedBaselineNameProvenanceSha256": fingerprint(historical),
        "publishedBaselineNamesWithCurrentReceipt": len(overlap),
        "publishedBaselineNamesToCarryForward": len(historical_only),
        "publishedBaselineNamesToCarryForwardSha256": fingerprint(sorted(historical_only)),
        "publishedBaselineNamesPresentInCurrentAuditFiles": len(historical),
        "publishedBaselineDirectFilesWithoutCurrentPin": missing_pins,
        "distinctCandidateNamesIncludingHistoricalBaseline": len(names.keys() | historical.keys()),
        "provisionalSourceGraph": {
            "directModules": len(candidate_roots),
            "dependencyOnlyModules": len(graph) - len(candidate_roots),
            "serialModules": len(graph_order),
            "graphSha256": fingerprint(graph),
            "serialOrderSha256": fingerprint(graph_order),
            "completeImportHeaderAudit": False,
        },
        "freshCombinedSourceBuild": False,
        "finalReleaseInventoryFrozen": False,
        "completeF24": False,
        "completeGoal": False,
    }
    return summary, names, sources, historical, graph_order


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("record", "verify", "export"))
    mode = parser.parse_args().mode
    summary, names, sources, historical, graph_order = collect()
    if mode == "export":
        print(json.dumps({
            "inventory": summary, "names": names, "sources": sources, "publishedBaseline": historical,
            "provisionalSerialOrder": graph_order,
        }, sort_keys=True))
        return
    if mode == "record":
        TARGET.write_bytes((json.dumps(summary, indent=2) + "\n").replace("\n", "\r\n").encode("utf-8"))
    else:
        assert load(TARGET) == summary, "The provisional inventory differs from the current pinned evidence."
    fields = ("passed", "distinctAuditedNames", "overlappingAuditNameClaims", "pinnedTrackedLeanSources",
              "publishedBaselineNamesToCarryForward", "distinctCandidateNamesIncludingHistoricalBaseline",
              "acceptedChallengeRows", "finalReleaseInventoryFrozen")
    print(json.dumps({field: summary[field] for field in fields}))


if __name__ == "__main__":
    main()
