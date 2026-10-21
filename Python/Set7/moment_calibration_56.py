"""Resumable fresh-key RC4 z16/z32 calibration for the total-failure route.

The observed guard is useful only with the separate exact-law population
premise. It cannot by itself certify the probability of rejection.
"""

import argparse
import json
import sys
from hashlib import sha256
from pathlib import Path

from Python.Set7.Solution7_56 import (
    REFERENCE_TABLE_SHA256,
    Z16_INDEX,
    Z32_INDEX,
    Rc4CookieOracle,
    reference_counts,
)
from Python.Set7.rc4_moments import (
    EMPIRICAL_INTERIOR_MINIMUM_SAMPLES,
    TOTAL_MINIMUM_CALIBRATION_SAMPLES,
    check_empirical_interior_row,
    check_total_row,
)
from Python.Set7.reference_run_56 import _replace_with_retry, _write_atomically

CHECKPOINT_INTERVAL = 1_000_000
EMPIRICAL_INTERIOR_PROTOCOL = "2026-10-17-fixed-2p39-v1"


def _validate(state: dict, samples: int) -> None:
    if (
        state.get("Version") != 1
        or state.get("Samples") != samples
        or state.get("ReferenceSha256") != REFERENCE_TABLE_SHA256
    ):
        raise ValueError("RC4 calibration checkpoint metadata mismatch")
    protocol = state.get("EmpiricalInteriorProtocol")
    if protocol is not None and protocol != EMPIRICAL_INTERIOR_PROTOCOL:
        raise ValueError("Unknown RC4 empirical-interior protocol")
    completed = state.get("Completed")
    if type(completed) is not int or not 0 <= completed <= samples:
        raise ValueError("Invalid RC4 calibration sample count")
    for name in ("Z16", "Z32"):
        row = state.get(name)
        if (
            not isinstance(row, list)
            or len(row) != 256
            or any(type(value) is not int or value < 0 for value in row)
            or sum(row) != completed
        ):
            raise ValueError("Invalid RC4 calibration histogram")


def _load_checkpoint(path: Path, samples: int) -> dict | None:
    temporary = path.with_name(path.name + ".tmp")

    def read_valid(candidate: Path) -> dict | None:
        if not candidate.exists():
            return None
        try:
            state = json.loads(candidate.read_bytes())
            _validate(state, samples)
            return state
        except (ValueError, TypeError, AttributeError):
            return None

    main = read_valid(path)
    newer = read_valid(temporary)
    if newer is not None and (
        main is None
        or (
            newer["Completed"] > main["Completed"]
            and newer.get("EmpiricalInteriorProtocol") == main.get("EmpiricalInteriorProtocol")
            and all(
                newer[name][value] >= main[name][value]
                for name in ("Z16", "Z32")
                for value in range(256)
            )
        )
    ):
        _replace_with_retry(temporary, path)
        return newer
    if main is None and path.exists():
        raise ValueError("Invalid RC4 calibration checkpoint")
    return main


def run(
    samples: int,
    max_new_queries: int | None = None,
    *,
    output_dir: Path | None = None,
    oracle: Rc4CookieOracle | None = None,
) -> dict:
    if type(samples) is not int or not 1 <= samples <= (1 << 63) - 1:
        raise ValueError("RC4 calibration sample count must fit a signed 64-bit counter")
    if max_new_queries is not None and (
        type(max_new_queries) is not int or max_new_queries < 1
    ):
        raise ValueError("max_new_queries must be positive")
    reference_counts()  # Verify the fixed weights before drawing fresh keys.
    output_dir = output_dir or Path.cwd() / "outputs" / "7.56"
    path = output_dir / f"total-calibration-{samples}.json"
    oracle = oracle or Rc4CookieOracle()
    starting_queries = oracle.queries
    state = _load_checkpoint(path, samples)
    if state is None:
        state = {
            "Version": 1,
            "Samples": samples,
            "ReferenceSha256": REFERENCE_TABLE_SHA256,
            "Completed": 0,
            "Z16": [0] * 256,
            "Z32": [0] * 256,
            "EmpiricalInteriorProtocol": (
                EMPIRICAL_INTERIOR_PROTOCOL
                if samples >= EMPIRICAL_INTERIOR_MINIMUM_SAMPLES
                else None
            ),
        }
    if (samples >= EMPIRICAL_INTERIOR_MINIMUM_SAMPLES and
            state.get("EmpiricalInteriorProtocol") != EMPIRICAL_INTERIOR_PROTOCOL):
        raise ValueError(
            "The RC4 empirical checkpoint lacks its predeclared protocol marker"
        )
    start = state["Completed"]
    remaining = max_new_queries if max_new_queries is not None else samples
    prefix = bytes(Z32_INDEX + 1)
    while state["Completed"] < samples and remaining:
        batch = min(CHECKPOINT_INTERVAL, samples - state["Completed"], remaining)
        for _ in range(batch):
            ciphertext = oracle.encrypt(prefix)
            state["Z16"][ciphertext[Z16_INDEX]] += 1
            state["Z32"][ciphertext[Z32_INDEX]] += 1
        state["Completed"] += batch
        remaining -= batch
        _write_atomically(path, json.dumps(state).encode("ascii"))
        print(
            f"RC4 total calibration: {state['Completed']:,}/{samples:,} samples saved",
            file=sys.stderr,
        )
    if oracle.queries - starting_queries != state["Completed"] - start:
        raise RuntimeError("RC4 calibration query count disagrees with checkpoint")
    if state["Completed"] != samples:
        return {
            "status": "checkpointed",
            "completedQueries": state["Completed"],
            "plannedQueries": samples,
            "checkpointPath": str(path),
        }

    checks = (
        check_total_row(tuple(state["Z16"]), 0),
        check_total_row(tuple(state["Z32"]), 1),
    )
    empirical = (
        check_empirical_interior_row(tuple(state["Z16"]), 0),
        check_empirical_interior_row(tuple(state["Z32"]), 1),
    )
    guard = all(row.observed_guard_passed for row in checks)
    budget = all(row.sample_budget_met for row in checks)
    empirical_guard = all(row.observed_guard_passed for row in empirical)
    empirical_budget = all(row.sample_budget_met for row in empirical)
    empirical_protocol = state.get("EmpiricalInteriorProtocol") == EMPIRICAL_INTERIOR_PROTOCOL
    result = {
        "status": "observed-guard-passed" if guard and budget else "not-qualified",
        "sampleQueries": samples,
        "totalProfileBudgetMet": budget,
        "observedGuardPassed": guard,
        "empiricalInteriorObservedGuardPassed": empirical_guard,
        "empiricalInteriorSampleBudgetMet": empirical_budget,
        "empiricalInteriorProtocolPredeclared": empirical_protocol,
        "freshIndependentEmpiricalInteriorFalseCertificationBound": (
            "2^-130" if empirical_guard and empirical_budget and empirical_protocol else None
        ),
        "failedShifts": [
            [item.shift for item in row.checks if not item.passed] for row in checks
        ],
        "referenceSha256": REFERENCE_TABLE_SHA256,
        "checkpointSha256": sha256(path.read_bytes()).hexdigest(),
        "populationHypothesis": "RC4ScoreMomentTotal.Interior",
        "populationHypothesisProved": False,
        "samplingAssumptions": [
            "independent-uniform-128-bit-keys-per-query",
            "independent-calibration-and-attack-samples",
        ] + (["empirical-interior-samples-independent-of-fixed-reference-table"]
             if empirical_protocol else []),
        "conditionalTotalFailureBound": "2^-128" if budget else None,
        "conditionalFailureIncludes": [
            "calibration-rejection", "wrong-cookie", "missing-margin"
        ] if budget else [],
        "acceptedBadMeanBound": "2^-130" if budget else None,
        "actualPopulationInteriorProved": False,
        "unconditionalFailureBoundCertified": False,
    }
    _write_atomically(
        output_dir / f"total-calibration-{samples}-result.json",
        json.dumps(result).encode("ascii"),
    )
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=int, help=f"total theorem needs at least {TOTAL_MINIMUM_CALIBRATION_SAMPLES}")
    parser.add_argument("max_new_queries", type=int, nargs="?")
    arguments = parser.parse_args()
    print(json.dumps(run(arguments.samples, arguments.max_new_queries)))


if __name__ == "__main__":
    main()
