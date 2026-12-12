"""Regression tests for the Challenge 66 scoped acceptance receipt."""

import json
import sys
from hashlib import sha256
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_live_closure_ledger as ledger  # noqa: E402

CLAIM = ledger.ROOT / "docs/benchmarks/challenge66-scoped-result.json"


def test_numeric_receipt_matches_its_inputs():
    ledger.check_scoped_result66(CLAIM)


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ("priorResult", "numeric"),
        ("missingInput", "receipt chain"),
        ("tamperedInput", "Changed Challenge 66 evidence"),
        ("failedCompile", "compile evidence"),
        ("newAxiom", "names or axioms"),
        ("missingQuery", "names or axioms"),
    ],
)
def test_inconsistent_numeric_receipts(tmp_path, mutation, message):
    claim = json.loads(CLAIM.read_bytes())
    replay = json.loads((ledger.ROOT / claim["combinedScopedReplay"]).read_bytes())
    if mutation == "priorResult":
        claim["wholeResultTheorem"] = claim["hostContractTheorem"]
    if mutation == "missingInput":
        claim["proofReceipts"].pop()
    if mutation == "tamperedInput":
        replay["sourceReceiptSha256Lf"][claim["proofReceipts"][0]] = "0" * 64
    if mutation == "failedCompile":
        replay["freshCompile"][replay["freshModules"][0]]["exitCode"] = 1
    if mutation == "newAxiom":
        replay["axiomDependencies"][claim["wholeResultTheorem"]].append("extra")
    if mutation == "missingQuery":
        replay["axiomDependencies"].pop(claim["hostContractTheorem"])
    scratch = tmp_path / "replay.json"
    scratch.write_text(json.dumps(replay), encoding="utf-8")
    claim["combinedScopedReplay"] = str(scratch)
    changed = tmp_path / "claim.json"
    changed.write_text(json.dumps(claim), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        ledger.check_scoped_result66(changed)


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ("digest", "dependency receipt"),
        ("staleSource", "Changed Challenge 66 dependency lean/"),
        ("missingModule", "Incomplete Challenge 66 dependency replay"),
        ("failedCompile", "Incomplete Challenge 66 dependency replay"),
        ("missingResult", "dependency names or axioms"),
        ("extraAxiom", "dependency names or axioms"),
        ("changedDependencies", "dependency names or axioms"),
    ],
)
def test_inconsistent_dependency_replay(tmp_path, mutation, message):
    claim = json.loads(CLAIM.read_bytes())
    fresh = json.loads((ledger.ROOT / claim["freshDependencyReplay"]).read_bytes())
    module = fresh["serialOrder"][0]
    theorem = claim["wholeResultTheorem"]
    if mutation == "staleSource":
        fresh["sourcePins"][f"lean/{module}.lean"]["sha256Lf"] = "0" * 64
    elif mutation == "missingModule":
        del fresh["compilations"][module]
    elif mutation == "failedCompile":
        fresh["compilations"][module][-1]["exitCode"] = 1
    elif mutation == "missingResult":
        fresh["axioms"]["replacement"] = fresh["axioms"].pop(theorem)
    elif mutation == "extraAxiom":
        fresh["axioms"][next(iter(fresh["axioms"]))].append("extra")
    elif mutation == "changedDependencies":
        fresh["axioms"][theorem] = []
    scratch = tmp_path / "fresh.json"
    raw = json.dumps(fresh).encode()
    scratch.write_bytes(raw)
    claim["freshDependencyReplay"] = str(scratch)
    if mutation != "digest":
        claim["freshDependencyReplaySha256Lf"] = sha256(raw).hexdigest()
    changed = tmp_path / "claim.json"
    changed.write_text(json.dumps(claim), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        ledger.check_scoped_result66(changed)
