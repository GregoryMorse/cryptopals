"""Run the bounded 125-bit Challenge 66 route on a fixed public fixture.

This is a functional validation run. Its outcome is not evidence that the
deterministic SHA-256 predicate obeys the ideal reached-history law.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from time import perf_counter

from Python.Set8.Solution8_66 import (
    FULL_WIDTH_BITS,
    FaultOracle,
    deterministic_fault_fixed,
    deterministic_fault_fixed_manual,
    recover_with_scalar_candidates,
)
from Python.Set8.elliptic_curve import BASE_ORDER, BASE_POINT, WEIERSTRASS, Point


FIXTURE_SECRET = (BASE_ORDER + (1 << (FULL_WIDTH_BITS - 1))) // 2
RECOVERY_STAGES = FULL_WIDTH_BITS - 2


class ProgressOracle(FaultOracle):
    """Print milestones without exposing the victim's secret to the solver."""

    def __init__(self, secret: int, manual: bool, start: float) -> None:
        fault = deterministic_fault_fixed_manual if manual else deterministic_fault_fixed
        super().__init__(secret, FULL_WIDTH_BITS, fault=fault)
        self.completed_stages = 0
        self.start = start

    def multiply(self, point: Point) -> bool:
        accepted = super().multiply(point)
        if accepted:
            self.completed_stages += 1
            if self.completed_stages % 10 == 0 or self.completed_stages == RECOVERY_STAGES:
                print(
                    f"stage {self.completed_stages}/{RECOVERY_STAGES} "
                    f"elapsed={perf_counter() - self.start:.1f}s",
                    flush=True,
                )
        return accepted


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manual", action="store_true", help="Use the manual SHA-256 route")
    parser.add_argument("--output", type=Path, help="Write the successful run receipt as JSON")
    args = parser.parse_args()

    public = WEIERSTRASS.scale(BASE_POINT, FIXTURE_SECRET)
    assert public is not None
    started = perf_counter()
    oracle = ProgressOracle(FIXTURE_SECRET, args.manual, started)
    result = recover_with_scalar_candidates(oracle, public)
    if result.recovered != FIXTURE_SECRET or result.used_offline_fallback:
        raise AssertionError("the bounded full-width route did not recover the fixture")
    if oracle.completed_stages != RECOVERY_STAGES:
        raise AssertionError("the bounded route did not complete all recovery stages")

    receipt = {
        "challenge": 66,
        "route": "python-manual" if args.manual else "python-reference",
        "fixture_secret_formula": "(BASE_ORDER + 2^124) // 2",
        "secret_bits": FULL_WIDTH_BITS,
        "recovery_stages": oracle.completed_stages,
        "candidate_points": result.candidate_points,
        "oracle_queries": result.oracle_queries,
        "offline_fallback": result.used_offline_fallback,
        "elapsed_seconds": round(perf_counter() - started, 3),
        "recovered": result.recovered == FIXTURE_SECRET,
        "limitation": "one functional run; no source-distribution or failure-probability certificate",
    }
    print(json.dumps(receipt, indent=2), flush=True)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
