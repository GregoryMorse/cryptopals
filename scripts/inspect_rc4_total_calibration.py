"""Read-only exact-arithmetic progress report for Challenge 56 calibration.

Empirical moments support, but cannot prove, the RC4 population hypothesis.
Only the predeclared full sample budget and the separate qualified receipt
can advance the operational route.
"""

import argparse
import json
import sys
from fractions import Fraction
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set7.moment_calibration_56 import _validate  # noqa: E402
from Python.Set7.rc4_moments import (  # noqa: E402
    SCALE,
    TOTAL_MINIMUM_CALIBRATION_SAMPLES,
    check_empirical_interior_row,
    check_total_row,
    upper_weights,
)
from Python.Set7.Solution7_56 import reference_counts  # noqa: E402


def inspect(path: Path) -> dict:
    raw = path.read_bytes()
    state = json.loads(raw)
    _validate(state, TOTAL_MINIMUM_CALIBRATION_SAMPLES)
    count = state["Completed"]
    rows = []
    for position, name in enumerate(("Z16", "Z32")):
        histogram = tuple(state[name])
        guard = check_total_row(histogram, position) if count else None
        evidence = check_empirical_interior_row(histogram, position) if count else None
        weights = upper_weights(reference_counts()[position])
        first_limit = Fraction(-3, 1 << 22) if position == 0 else Fraction(-1, 1 << 21)
        second_limit = Fraction(7, 1 << 21) if position == 0 else Fraction(7, 1 << 22)
        if count:
            first = [
                Fraction(
                    sum(c * w for c, w in zip(histogram, row, strict=True)),
                    count * SCALE,
                )
                for row in weights
            ]
            second = [
                Fraction(
                    sum(c * w * w for c, w in zip(histogram, row, strict=True)),
                    count * SCALE**2,
                )
                for row in weights
            ]
            first_worst = max(first)
            second_worst = max(second)
        else:
            first_worst = second_worst = None
        rows.append(
            {
                "position": "z16" if position == 0 else "z32",
                "empiricalFirstHeadroom": str(first_limit - first_worst)
                if count
                else None,
                "empiricalSecondHeadroom": str(second_limit - second_worst)
                if count
                else None,
                "empiricalInteriorPassed": bool(
                    count
                    and first_worst <= first_limit
                    and second_worst <= second_limit
                ),
                "observedTotalGuardPassed": guard.observed_guard_passed
                if guard
                else None,
                "observedEmpiricalInteriorGuardPassed": evidence.observed_guard_passed
                if evidence
                else None,
                "empiricalInteriorSampleBudgetMet": evidence.sample_budget_met
                if evidence
                else False,
                "failedShifts": [
                    check.shift for check in guard.checks if not check.passed
                ]
                if guard
                else None,
            }
        )
    return {
        "checkpointSha256": sha256(raw).hexdigest(),
        "completed": count,
        "planned": TOTAL_MINIMUM_CALIBRATION_SAMPLES,
        "sampleBudgetMet": count == TOTAL_MINIMUM_CALIBRATION_SAMPLES,
        "populationHypothesis": "RC4ScoreMomentTotal.Interior",
        "populationHypothesisProved": False,
        "rows": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "checkpoint",
        type=Path,
        nargs="?",
        default=ROOT
        / "outputs"
        / "7.56"
        / f"total-calibration-{TOTAL_MINIMUM_CALIBRATION_SAMPLES}.json",
    )
    args = parser.parse_args()
    print(json.dumps(inspect(args.checkpoint), indent=2))


if __name__ == "__main__":
    main()
