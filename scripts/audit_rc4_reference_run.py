"""Independently score a Challenge 56 C# reference-run checkpoint.

The published reference table is hash-pinned, but its closeness to the exact
RC4 key distribution remains an explicit unproved premise. This audit checks
the experiment's saved counts and cross-language scoring, not that premise.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set7.rc4_qualification import load_qualified_calibration  # noqa: E402
from Python.Set7.Solution7_56 import (  # noqa: E402
    COOKIE,
    REFERENCE_CONDITIONAL_SAMPLE_BUDGET,
    REFERENCE_TABLE_SHA256,
    reference_counts,
    reference_integer_likelihood_margin,
    reference_observed_guard,
)

RUNS = 16
REFERENCE_SAMPLES = 1 << 45


def _pooled_interior_diagnostic(
    row: list[int], reference: tuple[int, ...]
) -> dict | None:
    """Plug observed rates into Lean's population thresholds, without inference."""
    total = sum(row)
    if total == 0:
        return None
    mode = max(range(256), key=reference.__getitem__)
    mode_gap = row[mode] - max(row[value] for value in range(256) if value != mode)
    xor_distance = max(
        sum(abs(row[value ^ shift] - row[value]) for value in range(256))
        for shift in range(256)
    )
    minimum, maximum = min(row), max(row)
    checks = {
        "lowerBin": minimum * REFERENCE_SAMPLES >= 137_217_261_181 * total,
        "upperBin": maximum * REFERENCE_SAMPLES <= 142_383_746_746 * total,
        "publishedModeGap": mode_gap * REFERENCE_SAMPLES >= 2_608_348_203 * total,
        "xorDistance": xor_distance * REFERENCE_SAMPLES <= 78_331_965_852 * total,
    }
    return {
        "checks": checks,
        "allObservedChecksPass": all(checks.values()),
        "minRate": minimum / total,
        "maxRate": maximum / total,
        "publishedModeGapRate": mode_gap / total,
        "maxXorDistanceRate": xor_distance / total,
    }


def audit(
    checkpoint_path: Path,
    result_path: Path | None = None,
    *,
    calibration_result_path: Path | None = None,
) -> dict:
    raw = checkpoint_path.read_bytes()
    state = json.loads(raw)
    samples = state["SamplesPerAlignment"]
    length = state["CookieLength"]
    if (
        state["Version"] != 1
        or type(samples) is not int
        or samples < 1
        or length != len(COOKIE)
        or state["ReferenceSha256"] != REFERENCE_TABLE_SHA256
        or len(state["Completed"]) != RUNS
        or len(state["Z16"]) != RUNS
        or len(state["Z32"]) != length - 16
    ):
        raise ValueError("RC4 reference checkpoint metadata mismatch")

    completed = state["Completed"]
    for run, count in enumerate(completed):
        if type(count) is not int or not 0 <= count <= samples:
            raise ValueError(f"Invalid completed count at alignment {run}")
        rows = [state["Z16"][run]]
        if run < length - 16:
            rows.append(state["Z32"][run])
        for row in rows:
            if (
                len(row) != 256
                or any(type(value) is not int or value < 0 for value in row)
                or sum(row) != count
            ):
                raise ValueError(f"Invalid histogram at alignment {run}")

    z16_reference, z32_reference = reference_counts()
    reference_guard_present = reference_observed_guard(
        z16_reference
    ) and reference_observed_guard(z32_reference)
    # Diagnostic only: the known test-fixture cookie is used here to undo the
    # XOR after collection. The attack and its result never use this pooling.
    # It checks the oracle's observed byte law against the pinned paper data,
    # but cannot certify the exact RC4 population or a 2^-128 tail.
    pooled = [[0] * 256, [0] * 256]
    for run, count in enumerate(completed):
        if count == 0:
            continue
        for value in range(256):
            pooled[0][value] += state["Z16"][run][value ^ COOKIE[run]]
            if run < length - 16:
                pooled[1][value] += state["Z32"][run][value ^ COOKIE[16 + run]]
    reference_rows = (z16_reference, z32_reference)
    pooled_totals = tuple(sum(row) for row in pooled)
    pooled_interior = tuple(
        _pooled_interior_diagnostic(row, reference)
        for row, reference in zip(pooled, reference_rows, strict=True)
    )
    pooled_max_rate_differences = tuple(
        max(
            abs(row[value] / total - reference[value] / (1 << 45))
            for value in range(256)
        )
        if total
        else None
        for row, total, reference in zip(
            pooled, pooled_totals, reference_rows, strict=True
        )
    )
    decisions: dict[int, tuple[int, int]] = {}
    for run, count in enumerate(completed):
        if count != samples:
            continue
        decisions[run] = reference_integer_likelihood_margin(
            tuple(state["Z16"][run]), z16_reference
        )
        if run < length - 16:
            decisions[16 + run] = reference_integer_likelihood_margin(
                tuple(state["Z32"][run]), z32_reference
            )

    complete = all(count == samples for count in completed)
    margin_threshold = 2 * samples * 8193
    summary = {
        "status": "complete" if complete else "checkpointed",
        "completedQueries": sum(completed),
        "plannedQueries": RUNS * samples,
        "scoredPositions": len(decisions),
        "scoredPositionsWithMarginCertificate": sum(
            decision[1] > margin_threshold for decision in decisions.values()
        ),
        "matchingKnownCookiePositions": sum(
            decision[0] == COOKIE[position] for position, decision in decisions.items()
        ),
        "conditionalBoundApplies": samples >= REFERENCE_CONDITIONAL_SAMPLE_BUDGET,
        "fixedTableAccuracyProved": False,
        "unconditionalFailureBoundCertified": False,
        "referenceObservedGuardPresent": reference_guard_present,
        "pooledKnownCookieZ16Samples": pooled_totals[0],
        "pooledKnownCookieZ32Samples": pooled_totals[1],
        "pooledKnownCookieTopByte": {
            "z16": (
                max(range(256), key=pooled[0].__getitem__) if pooled_totals[0] else None
            ),
            "z32": (
                max(range(256), key=pooled[1].__getitem__) if pooled_totals[1] else None
            ),
        },
        "pooledKnownCookieMaxRateDifference": {
            "z16": pooled_max_rate_differences[0],
            "z32": pooled_max_rate_differences[1],
        },
        "pooledKnownCookieInteriorPlugIn": {
            "z16": pooled_interior[0],
            "z32": pooled_interior[1],
        },
        "checkpointSha256": hashlib.sha256(raw).hexdigest(),
    }
    if complete:
        candidate = bytes(decisions[position][0] for position in range(length))
        margins = [str(decisions[position][1]) for position in range(length)]
        summary["candidateHex"] = candidate.hex()
        summary["margins"] = margins
        summary["hostMarginThreshold"] = str(margin_threshold)
        summary["hostMarginCertificatePresent"] = all(
            decision[1] > margin_threshold for decision in decisions.values()
        )
        summary["matchesKnownCookie"] = candidate == COOKIE

    if result_path is not None:
        if not complete:
            raise ValueError("Cannot audit a final result from a partial checkpoint")
        result = json.loads(result_path.read_bytes())
        for field in (
            "sampleQueries",
            "candidateHex",
            "margins",
            "hostMarginThreshold",
            "hostMarginCertificatePresent",
            "matchesKnownCookie",
            "conditionalBoundApplies",
            "fixedTableAccuracyProved",
            "unconditionalFailureBoundCertified",
            "referenceObservedGuardPresent",
            "checkpointSha256",
        ):
            expected = summary[
                "completedQueries" if field == "sampleQueries" else field
            ]
            if result.get(field) != expected:
                raise ValueError(f"C# result disagrees on {field}")
        expected_status = (
            "reference-guard-failed"
            if not summary["referenceObservedGuardPresent"]
            else "candidate-with-margin-certificate"
            if summary["hostMarginCertificatePresent"]
            else "no-margin-certificate"
        )
        if (
            result.get("status") != expected_status
            or result.get("sampleCountPerAlignment") != samples
            or result.get("referenceSha256") != REFERENCE_TABLE_SHA256
        ):
            raise ValueError("C# result metadata mismatch")
        qualified = result.get("qualifiedCalibration") is True
        if calibration_result_path is not None and not qualified:
            raise ValueError("Calibration receipt supplied for an unqualified result")
        if qualified:
            if calibration_result_path is None:
                raise ValueError("Qualified result needs its calibration receipt")
            if samples < REFERENCE_CONDITIONAL_SAMPLE_BUDGET:
                raise ValueError("Qualified attack used an insufficient sample budget")
            receipt = load_qualified_calibration(calibration_result_path)
            expected_stem = f"reference-qualified-{samples}-{receipt.result_sha256}"
            if (
                checkpoint_path.stem != expected_stem
                or result_path.stem != f"{expected_stem}-result"
            ):
                raise ValueError("Qualified attack filename does not bind the receipt")
            expected_receipt_fields = {
                "calibrationResultSha256": receipt.result_sha256,
                "calibrationCheckpointSha256": receipt.checkpoint_sha256,
                "populationHypothesis": "RC4ScoreMomentTotal.Interior",
                "populationHypothesisProved": False,
                "conditionalTotalFailureBound": "2^-128",
            }
            for field, expected in expected_receipt_fields.items():
                if result.get(field) != expected:
                    raise ValueError(f"Qualified result disagrees on {field}")
            summary["calibrationReceiptMatches"] = True
        elif result.get("qualifiedCalibration") not in (None, False):
            raise ValueError("Invalid qualifiedCalibration flag")
        expected_release = (
            summary["candidateHex"]
            if qualified
            and summary["referenceObservedGuardPresent"]
            and summary["hostMarginCertificatePresent"]
            else None
        )
        if result.get("releasedCandidateHex") != expected_release:
            raise ValueError("Result disagrees on releasedCandidateHex")
        summary["crossLanguageResultMatches"] = True
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("--result", type=Path)
    parser.add_argument("--calibration-result", type=Path)
    args = parser.parse_args()
    print(
        json.dumps(
            audit(
                args.checkpoint,
                args.result,
                calibration_result_path=args.calibration_result,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
