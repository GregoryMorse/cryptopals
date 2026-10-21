"""Validate the fresh RC4 moment-calibration receipt before a new attack run.

The receipt certifies the observable decision and its file identity. It does
not prove that the fixed output-law hypothesis or the OS entropy model holds.
"""

import json
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .rc4_moments import (
    EMPIRICAL_INTERIOR_MINIMUM_SAMPLES,
    TOTAL_MINIMUM_CALIBRATION_SAMPLES,
    check_empirical_interior_row,
    check_total_row,
)
from .Solution7_56 import REFERENCE_TABLE_SHA256

CACHED_EMPIRICAL_RESULT = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "rc4_empirical_2p39"
    / f"total-calibration-{EMPIRICAL_INTERIOR_MINIMUM_SAMPLES}-result.json"
)


def cached_empirical_result_path() -> Path | None:
    """Return the committed receipt, if the long one-time sample has finished."""
    return CACHED_EMPIRICAL_RESULT if CACHED_EMPIRICAL_RESULT.is_file() else None


@dataclass(frozen=True)
class QualifiedCalibration:
    samples: int
    result_sha256: str
    checkpoint_sha256: str


@dataclass(frozen=True)
class EmpiricalInteriorEvidence:
    samples: int
    passed: bool
    result_sha256: str
    checkpoint_sha256: str
    failed_shifts: tuple[tuple[int, ...], tuple[int, ...]]


def _histogram(value: object, samples: int) -> tuple[int, ...]:
    if (
        not isinstance(value, list)
        or len(value) != 256
        or any(type(count) is not int or count < 0 for count in value)
        or sum(value) != samples
    ):
        raise ValueError("Invalid RC4 calibration histogram")
    return tuple(value)


def load_qualified_calibration(result_path: Path) -> QualifiedCalibration:
    """Recompute the full observed guard and bind it to its saved checkpoint."""
    result_path = Path(result_path)
    raw_result = result_path.read_bytes()
    result = json.loads(raw_result)
    if not isinstance(result, dict):
        raise ValueError("Invalid RC4 calibration result")
    samples = result.get("sampleQueries")
    if type(samples) is not int or samples < TOTAL_MINIMUM_CALIBRATION_SAMPLES:
        raise ValueError("RC4 total calibration sample budget is incomplete")
    if result_path.name != f"total-calibration-{samples}-result.json":
        raise ValueError("RC4 calibration result filename disagrees with sample budget")
    empirical_protocol = result.get("empiricalInteriorProtocolPredeclared") is True
    if empirical_protocol and samples < EMPIRICAL_INTERIOR_MINIMUM_SAMPLES:
        raise ValueError("RC4 empirical protocol sample budget is incomplete")
    assumptions = [
        "independent-uniform-128-bit-keys-per-query",
        "independent-calibration-and-attack-samples",
    ]
    if empirical_protocol:
        assumptions.append(
            "empirical-interior-samples-independent-of-fixed-reference-table"
        )
    if (
        result.get("status") != "observed-guard-passed"
        or result.get("totalProfileBudgetMet") is not True
        or result.get("observedGuardPassed") is not True
        or result.get("failedShifts") != [[], []]
        or result.get("referenceSha256") != REFERENCE_TABLE_SHA256
        or result.get("populationHypothesis") != "RC4ScoreMomentTotal.Interior"
        or result.get("populationHypothesisProved") is not False
        or result.get("samplingAssumptions") != assumptions
        or result.get("conditionalTotalFailureBound") != "2^-128"
        or result.get("conditionalFailureIncludes")
        != ["calibration-rejection", "wrong-cookie", "missing-margin"]
        or result.get("acceptedBadMeanBound") != "2^-130"
        or result.get("unconditionalFailureBoundCertified") is not False
    ):
        raise ValueError("RC4 calibration receipt is not qualified")
    checkpoint_path = result_path.with_name(f"total-calibration-{samples}.json")
    raw_checkpoint = checkpoint_path.read_bytes()
    checkpoint_sha256 = sha256(raw_checkpoint).hexdigest()
    if result.get("checkpointSha256") != checkpoint_sha256:
        raise ValueError("RC4 calibration checkpoint hash mismatch")
    checkpoint = json.loads(raw_checkpoint)
    if (
        not isinstance(checkpoint, dict)
        or any(
            checkpoint.get(name) != expected
            for name, expected in (
                ("Version", 1),
                ("Samples", samples),
                ("Completed", samples),
                ("ReferenceSha256", REFERENCE_TABLE_SHA256),
            )
        )
        or any(
            type(checkpoint.get(name)) is not int
            for name in ("Version", "Samples", "Completed")
        )
    ):
        raise ValueError("RC4 calibration checkpoint metadata mismatch")
    if empirical_protocol != (
        checkpoint.get("EmpiricalInteriorProtocol") == "2026-10-17-fixed-2p39-v1"
    ):
        raise ValueError("RC4 empirical protocol marker disagrees with checkpoint")
    rows = (
        _histogram(checkpoint.get("Z16"), samples),
        _histogram(checkpoint.get("Z32"), samples),
    )
    if not all(
        check_total_row(row, position).observed_guard_passed
        for position, row in enumerate(rows)
    ):
        raise ValueError("RC4 calibration checkpoint fails the total guard")
    return QualifiedCalibration(
        samples, sha256(raw_result).hexdigest(), checkpoint_sha256
    )


def load_empirical_interior_evidence(result_path: Path) -> EmpiricalInteriorEvidence:
    """Independently check the predeclared fresh-sample moment test receipt.

    The file and source code cannot attest that the keys really were IID or
    independent of the fixed table. Those remain the sampling assumptions of
    the Lean false-certification theorem.
    """
    result_path = Path(result_path)
    raw_result = result_path.read_bytes()
    result = json.loads(raw_result)
    if not isinstance(result, dict):
        raise ValueError("Invalid RC4 empirical result")
    samples = result.get("sampleQueries")
    if type(samples) is not int or samples < EMPIRICAL_INTERIOR_MINIMUM_SAMPLES:
        raise ValueError("RC4 empirical sample budget is incomplete")
    if result_path.name != f"total-calibration-{samples}-result.json":
        raise ValueError("RC4 empirical result filename disagrees with budget")
    if (
        result.get("empiricalInteriorProtocolPredeclared") is not True
        or result.get("empiricalInteriorSampleBudgetMet") is not True
        or result.get("referenceSha256") != REFERENCE_TABLE_SHA256
        or result.get("populationHypothesis") != "RC4ScoreMomentTotal.Interior"
        or result.get("populationHypothesisProved") is not False
        or result.get("samplingAssumptions")
        != [
            "independent-uniform-128-bit-keys-per-query",
            "independent-calibration-and-attack-samples",
            "empirical-interior-samples-independent-of-fixed-reference-table",
        ]
        or result.get("unconditionalFailureBoundCertified") is not False
    ):
        raise ValueError("RC4 empirical receipt metadata mismatch")
    checkpoint_path = result_path.with_name(f"total-calibration-{samples}.json")
    raw_checkpoint = checkpoint_path.read_bytes()
    checkpoint_hash = sha256(raw_checkpoint).hexdigest()
    if result.get("checkpointSha256") != checkpoint_hash:
        raise ValueError("RC4 empirical checkpoint hash mismatch")
    checkpoint = json.loads(raw_checkpoint)
    if (
        not isinstance(checkpoint, dict)
        or any(
            checkpoint.get(name) != expected
            for name, expected in (
                ("Version", 1),
                ("Samples", samples),
                ("Completed", samples),
                ("ReferenceSha256", REFERENCE_TABLE_SHA256),
                ("EmpiricalInteriorProtocol", "2026-10-17-fixed-2p39-v1"),
            )
        )
        or any(
            type(checkpoint.get(name)) is not int
            for name in ("Version", "Samples", "Completed")
        )
    ):
        raise ValueError("RC4 empirical checkpoint metadata mismatch")
    rows = (
        _histogram(checkpoint.get("Z16"), samples),
        _histogram(checkpoint.get("Z32"), samples),
    )
    checks = tuple(
        check_empirical_interior_row(row, position) for position, row in enumerate(rows)
    )
    passed = all(
        check.observed_guard_passed and check.sample_budget_met for check in checks
    )
    if result.get("empiricalInteriorObservedGuardPassed") is not passed or result.get(
        "freshIndependentEmpiricalInteriorFalseCertificationBound"
    ) != ("2^-130" if passed else None):
        raise ValueError("RC4 empirical result disagrees with histogram")
    return EmpiricalInteriorEvidence(
        samples=samples,
        passed=passed,
        result_sha256=sha256(raw_result).hexdigest(),
        checkpoint_sha256=checkpoint_hash,
        failed_shifts=tuple(
            tuple(check.shift for check in row.checks if not check.passed)
            for row in checks
        ),
    )
