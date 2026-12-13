"""Keep validation selection separate from total failure and check the Lean evidence."""

import copy
import json
import sys
from hashlib import sha256
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_live_closure_ledger as ledger  # noqa: E402


@pytest.fixture
def live():
    return json.loads(ledger.LEDGER.read_bytes())


def test_validation_receipt_matches_paper_and_operational_rows(live):
    ledger.check_scoped_result56(live)


@pytest.mark.parametrize(
    ("field", "substitution"),
    [
        ("conditionsOnPass", True),
        ("evidenceEvent", "operational_failure GIVEN validation_pass"),
        ("validationRejectionIncluded", True),
        ("operationalCalibrationRejectionIncluded", False),
        ("populationLawProved", True),
        ("status", "accepted-unconditionally"),
        ("empiricalEvidence", "joint bound conditional on validation passing"),
        ("validationReceiptSha256Lf", "0" * 64),
    ],
)
def test_overstated_result_rejected(live, field, substitution):
    live["conditionalResult56"][field] = substitution
    with pytest.raises(ValueError):
        ledger.check_scoped_result56(live)


def test_wrong_language_in_secondary_summary(live):
    live["acceptedWithNamedLimits"]["56"] = "joint theorem conditions on test passing"
    with pytest.raises(ValueError, match="joint event"):
        ledger.check_scoped_result56(live)


@pytest.mark.parametrize(
    "change", ["new_axiom", "missing_name", "changed_axioms", "source", "measurement"]
)
def test_bad_proof_rejected_even_with_matching_receipt_hash(live, tmp_path, change):
    result = live["conditionalResult56"]
    proof = json.loads((ledger.ROOT / result["validationReceipt"]).read_bytes())
    original = copy.deepcopy(proof)
    if change == "new_axiom":
        proof["axiomDependencies"][proof["theorems"][0]].append("extra")
    elif change == "missing_name":
        name = "Cryptopals.ValidationProbability.rare_pass_witness"
        proof["theorems"].remove(name)
        proof["theoremCount"] -= 1
        del proof["axiomDependencies"][name]
    elif change == "changed_axioms":
        proof["axiomDependencies"][proof["supplementaryQueries"][0]] = []
    elif change == "source":
        proof["sourceSha256LF"]["lean/ValidationProbability.lean"] = "0" * 64
    elif change == "measurement":
        del proof["measurements"]["Supplement"]
    assert original != proof
    scratch = tmp_path / "receipt.json"
    scratch.write_text(json.dumps(proof), encoding="utf-8")
    result["validationReceipt"] = str(scratch)
    result["validationReceiptSha256Lf"] = sha256(scratch.read_bytes()).hexdigest()
    with pytest.raises(ValueError):
        ledger.check_scoped_result56(live)
