"""Pin every curve proof to its declaration and its own allowed dependencies."""

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import replay_curve_evidence as audit  # noqa: E402


def test_cost_and_admission_names_reconcile():
    snapshot = json.loads(audit.curve.RECEIPT.read_bytes())
    names, previous, groups = audit.baseline(snapshot)
    assert len(set(names)) == len(names) == 421
    assert len(previous) == 369
    uncovered = set(names) - previous.keys()
    assert len(uncovered) == 52
    assert set(groups[audit.curve.JOINT]) <= previous.keys()
    assert set(groups["curve-paired-admission59-proofs"]) <= uncovered
    assert set(groups["sea-cumulative-matching59-proofs"]) <= uncovered


def sample():
    plan = {
        "projectImports": {"Base": [], "A": ["Base"], "Bridge": ["A"], "B": ["Bridge"]},
        "serialOrder": ["Base", "A", "Bridge", "B"],
        "declarations": {"A.x": "A", "B.y": "B"},
        "queries": {"static": {"Audit": ["A.x", "B.y"]}},
    }
    names = ["A.x", "B.y"]
    roots = audit.declaration_roots(plan, names)
    rows = {59: {"names": names}}
    expected = {"A.x": ["propext"]}
    context = {"curveSnapshotSha256Lf": "a" * 64}
    data = plan, rows, expected, plan["serialOrder"], roots, context
    run = {
        "seconds": 1.0,
        "peakWorkingSetBytes": 1000,
        "warnings": 0,
        "exitCode": 0,
        "leanCapMiB": 2048,
    }
    compiled = {
        m: {"objects": {".olean": "b" * 64}, "runs": [run.copy()]}
        for m in plan["serialOrder"][1:]
    }
    text = audit.scoped.query_source(["A", "B"], names)
    evidence = {
        "prebuiltObjectsSha256": "c" * 64,
        "compiled": compiled,
        "queries": [
            {
                "querySha256Lf": audit.sha256(text.encode()).hexdigest(),
                "axioms": {"A.x": ["propext"], "B.y": []},
                "runs": [run.copy()],
            }
        ],
    }
    return data, evidence


def test_forced_source_rebuild_includes_indirect_links(tmp_path):
    (plan, _, _, order, roots, _), _ = sample()
    graph = plan["projectImports"]
    for module in order:
        audit.scoped.object_path(tmp_path, module).touch()
    assert audit.scoped.partition(graph, order, tmp_path, force=roots) == (
        ["A", "Bridge", "B"],
        ["Base"],
    )
    with pytest.raises(ValueError, match="outside"):
        audit.scoped.partition(graph, order, tmp_path, force=["Missing"])


def test_comparison_counts_only_preexisting_individual_lists():
    result = audit.validate(*sample())
    assert result["comparedToEarlierIndividualLists"] == 1
    assert result["distinctNames"] == 2
    assert result["summary"]["prebuiltModules"] == 1
    assert result["summary"]["rebuiltModules"] == 3
    assert not result["freshProjectSources"]
    assert not result["completeF23"]
    assert "scopedComparison" not in result


@pytest.mark.parametrize("kind", ["extra", "removed", "omitted"])
def test_declaration_drift(kind):
    (plan, rows, *_), _ = sample()
    if kind == "extra":
        plan["declarations"]["B.z"] = "B"
    elif kind == "removed":
        del plan["declarations"]["A.x"]
    else:
        plan["queries"]["static"]["Audit"].pop()
    with pytest.raises(ValueError):
        audit.declaration_roots(plan, rows[59]["names"])


@pytest.mark.parametrize(
    "kind",
    [
        "skippedRoot",
        "skippedImporter",
        "changedAllowedList",
        "unapproved",
        "duplicate",
        "missing",
        "wrongModule",
        "failed",
        "extraQuery",
    ],
)
def test_incomplete_or_changed_proof_rejected(kind):
    data, evidence = sample()
    query = evidence["queries"][0]
    if kind == "skippedRoot":
        del evidence["compiled"]["B"]
    elif kind == "skippedImporter":
        del evidence["compiled"]["Bridge"]
    elif kind == "changedAllowedList":
        query["axioms"]["A.x"] = []
    elif kind == "unapproved":
        query["axioms"]["B.y"] = ["sorryAx"]
    elif kind == "duplicate":
        query["axioms"]["B.y"] = ["propext", "propext"]
    elif kind == "missing":
        del query["axioms"]["B.y"]
    elif kind == "wrongModule":
        query["querySha256Lf"] = "0" * 64
    elif kind == "failed":
        evidence["compiled"]["A"]["runs"][0]["exitCode"] = 1
    elif kind == "extraQuery":
        evidence["queries"].append(copy.deepcopy(query))
    with pytest.raises(ValueError):
        audit.validate(data, evidence)


def pinned():
    ledger = audit.replay.ledger
    live = json.loads(ledger.LEDGER.read_bytes())
    return ledger, live


def test_reconciled_declarations_have_complete_individual_answers():
    ledger, live = pinned()
    support = ledger.supporting_proofs(live)
    groups = {k: len(v) for k, v in support.items()}
    assert groups == {
        "curveOrder59": 421,
        "counterexamples47and48": 45,
        "validation56": 19,
        "scalar66": 31,
    }
    registry = json.loads((ledger.ROOT / live["scopedInventory"]).read_bytes())
    enrolled = {n: g["axioms"] for g in registry["axiomGroups"] for n in g["names"]}
    extra = audit.replay.support_union(support)
    assert len(extra) == 516
    shared = extra.keys() & enrolled.keys()
    assert len(shared) == 4 and all(extra[n] == enrolled[n] for n in shared)
    assert not support["curveOrder59"].keys() & enrolled.keys()


@pytest.mark.parametrize(
    "change",
    [
        "new",
        "old",
        "missing",
        "extraAxiom",
        "downgrade",
        "release",
        "failed",
        "identity",
    ],
)
def test_mutated_curve_receipt_cannot_replace_the_recorded_evidence(tmp_path, change):
    ledger, live = pinned()
    entry = live["curveDeclarationReplay"]
    report = json.loads((ledger.ROOT / entry["receipt"]).read_bytes())
    context, evidence = report["context"], report["evidence"]
    deps = evidence["queries"][0]["axioms"]
    new = context["newIndividualResults"]
    if change == "new":
        new.pop()
    elif change == "old":
        n = next(n for n, value in deps.items() if value and n not in new)
        deps[n] = []
        report["allListsSha256"] = audit.fingerprint(deps)
    elif change == "missing":
        del deps[new[0]]
    elif change == "extraAxiom":
        deps[new[0]] = ["sorryAx"]
        report["allListsSha256"] = audit.fingerprint(deps)
    elif change == "downgrade":
        context["previouslyIndividual"] -= 1
    elif change == "release":
        report["completeF23"] = True
    elif change == "failed":
        evidence["queries"][0]["runs"][-1]["exitCode"] = 1
    elif change == "identity":
        del evidence["compiled"][context["declarations"][new[0]]]
        report["summary"]["rebuiltModules"] -= 1
        report["summary"]["prebuiltModules"] += 1
    raw = json.dumps(report).encode()
    file = tmp_path / "replay.json"
    file.write_bytes(raw)
    entry["receipt"] = str(file)
    entry["sha256Lf"] = audit.sha256(raw).hexdigest()
    with pytest.raises(ValueError):
        ledger.supporting_proofs(live)
