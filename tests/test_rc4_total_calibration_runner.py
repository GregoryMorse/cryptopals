"""Fresh RC4 calibration samples both positions and resumes exactly."""

import json
from hashlib import sha256

import pytest

from Python.Set7.Solution7_56 import (
    REFERENCE_TABLE_SHA256,
    Rc4CookieOracle,
    rc4,
    reference_counts,
)
from Python.Set7.moment_calibration_56 import EMPIRICAL_INTERIOR_PROTOCOL, run
from Python.Set7.rc4_moments import EMPIRICAL_INTERIOR_MINIMUM_SAMPLES
from Python.Set7.rc4_qualification import load_empirical_interior_evidence


class FixedKeyEntropy:
    def __init__(self, key: bytes):
        self.key = key

    def bytes(self, count: int) -> bytes:
        assert count == len(self.key)
        return self.key


def test_calibration_resumes_both_known_keystream_positions(tmp_path):
    key = bytes(range(16))
    first_oracle = Rc4CookieOracle(entropy=FixedKeyEntropy(key))
    partial = run(5, 2, output_dir=tmp_path, oracle=first_oracle)
    assert partial["status"] == "checkpointed"
    assert partial["completedQueries"] == first_oracle.queries == 2

    resumed_oracle = Rc4CookieOracle(entropy=FixedKeyEntropy(key))
    result = run(5, output_dir=tmp_path, oracle=resumed_oracle)
    assert result["sampleQueries"] == 5
    assert resumed_oracle.queries == 3
    assert result["status"] == "not-qualified"
    assert not result["totalProfileBudgetMet"]
    assert result["populationHypothesis"] == "RC4ScoreMomentTotal.Interior"
    assert not result["populationHypothesisProved"]
    assert "independent-uniform-128-bit-keys-per-query" in result["samplingAssumptions"]
    assert "empirical-interior-samples-independent-of-fixed-reference-table" not in result["samplingAssumptions"]
    assert result["conditionalTotalFailureBound"] is None
    assert not result["empiricalInteriorSampleBudgetMet"]
    assert not result["empiricalInteriorProtocolPredeclared"]
    assert result["freshIndependentEmpiricalInteriorFalseCertificationBound"] is None
    assert result["acceptedBadMeanBound"] is None
    assert not result["actualPopulationInteriorProved"]
    assert not result["unconditionalFailureBoundCertified"]

    state = json.loads((tmp_path / "total-calibration-5.json").read_text())
    stream = rc4(bytes(32), key)
    assert state["Z16"] == [5 if value == stream[15] else 0 for value in range(256)]
    assert state["Z32"] == [5 if value == stream[31] else 0 for value in range(256)]


def test_calibration_rejects_corrupt_checkpoint(tmp_path):
    path = tmp_path / "total-calibration-5.json"
    path.write_text('{"Version": 1, "Samples": 5, "Completed": 3}')
    with pytest.raises(ValueError, match="checkpoint"):
        run(5, 1, output_dir=tmp_path, oracle=Rc4CookieOracle(
            entropy=FixedKeyEntropy(bytes(range(16)))
        ))


def test_new_large_experiment_records_fixed_empirical_protocol(tmp_path):
    oracle = Rc4CookieOracle(entropy=FixedKeyEntropy(bytes(range(16))))
    run(EMPIRICAL_INTERIOR_MINIMUM_SAMPLES, 1, output_dir=tmp_path, oracle=oracle)
    checkpoint = json.loads((tmp_path /
        f"total-calibration-{EMPIRICAL_INTERIOR_MINIMUM_SAMPLES}.json").read_text())
    assert checkpoint["Completed"] == 1
    assert checkpoint["EmpiricalInteriorProtocol"] == EMPIRICAL_INTERIOR_PROTOCOL


def test_large_experiment_rejects_checkpoint_without_predeclared_protocol(tmp_path):
    samples = EMPIRICAL_INTERIOR_MINIMUM_SAMPLES
    path = tmp_path / f"total-calibration-{samples}.json"
    path.write_text(json.dumps({
        "Version": 1,
        "Samples": samples,
        "ReferenceSha256": REFERENCE_TABLE_SHA256,
        "Completed": 0,
        "Z16": [0] * 256,
        "Z32": [0] * 256,
    }))
    with pytest.raises(ValueError, match="predeclared protocol marker"):
        run(samples, 1, output_dir=tmp_path, oracle=Rc4CookieOracle(
            entropy=FixedKeyEntropy(bytes(range(16)))
        ))


def test_resume_ignores_newer_temporary_checkpoint_with_different_protocol(tmp_path):
    samples = EMPIRICAL_INTERIOR_MINIMUM_SAMPLES
    oracle = Rc4CookieOracle(entropy=FixedKeyEntropy(bytes(range(16))))
    run(samples, 1, output_dir=tmp_path, oracle=oracle)
    path = tmp_path / f"total-calibration-{samples}.json"
    stale = json.loads(path.read_text())
    stale.pop("EmpiricalInteriorProtocol")
    stale["Completed"] = 2
    stale["Z16"][next(i for i, n in enumerate(stale["Z16"]) if n)] += 1
    stale["Z32"][next(i for i, n in enumerate(stale["Z32"]) if n)] += 1
    path.with_name(path.name + ".tmp").write_text(json.dumps(stale))
    result = run(samples, 1, output_dir=tmp_path, oracle=oracle)
    assert result["completedQueries"] == 2
    assert json.loads(path.read_text())["EmpiricalInteriorProtocol"] == (
        EMPIRICAL_INTERIOR_PROTOCOL
    )


def test_empirical_receipt_rechecks_counts_and_rejects_tampering(tmp_path):
    # This fabricated paper-table fixture tests receipt verification only.
    # It is not a fresh independent sample or statistical evidence.
    rows = reference_counts()
    samples = sum(rows[0])
    checkpoint_path = tmp_path / f"total-calibration-{samples}.json"
    checkpoint_path.write_text(json.dumps({
        "Version": 1,
        "Samples": samples,
        "ReferenceSha256": REFERENCE_TABLE_SHA256,
        "Completed": samples,
        "Z16": rows[0],
        "Z32": rows[1],
        "EmpiricalInteriorProtocol": EMPIRICAL_INTERIOR_PROTOCOL,
    }))
    result_path = tmp_path / f"total-calibration-{samples}-result.json"
    result = {
        "sampleQueries": samples,
        "empiricalInteriorProtocolPredeclared": True,
        "empiricalInteriorSampleBudgetMet": True,
        "empiricalInteriorObservedGuardPassed": True,
        "freshIndependentEmpiricalInteriorFalseCertificationBound": "2^-130",
        "referenceSha256": REFERENCE_TABLE_SHA256,
        "checkpointSha256": sha256(checkpoint_path.read_bytes()).hexdigest(),
        "populationHypothesis": "RC4ScoreMomentTotal.Interior",
        "populationHypothesisProved": False,
        "samplingAssumptions": [
            "independent-uniform-128-bit-keys-per-query",
            "independent-calibration-and-attack-samples",
            "empirical-interior-samples-independent-of-fixed-reference-table",
        ],
        "unconditionalFailureBoundCertified": False,
    }
    result_path.write_text(json.dumps(result))
    receipt = load_empirical_interior_evidence(result_path)
    assert receipt.passed
    assert receipt.failed_shifts == ((), ())

    result["checkpointSha256"] = "0" * 64
    result_path.write_text(json.dumps(result))
    with pytest.raises(ValueError, match="hash mismatch"):
        load_empirical_interior_evidence(result_path)

    flat = [samples // 256] * 256
    checkpoint = json.loads(checkpoint_path.read_text())
    checkpoint["Z16"] = flat
    checkpoint["Z32"] = flat
    checkpoint_path.write_text(json.dumps(checkpoint))
    result["checkpointSha256"] = sha256(checkpoint_path.read_bytes()).hexdigest()
    result_path.write_text(json.dumps(result))
    with pytest.raises(ValueError, match="disagrees with histogram"):
        load_empirical_interior_evidence(result_path)
