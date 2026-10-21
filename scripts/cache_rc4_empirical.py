"""Verify or install the one-time RC4 2^39-key empirical receipt.

The committed pair is a replayable statistical observation, not a proof of
the exact RC4 key-population hypothesis or the OS entropy assumptions.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set7.rc4_moments import EMPIRICAL_INTERIOR_MINIMUM_SAMPLES  # noqa: E402
from Python.Set7.rc4_qualification import (  # noqa: E402
    CACHED_EMPIRICAL_RESULT,
    load_empirical_interior_evidence,
    load_qualified_calibration,
)

SAMPLES = EMPIRICAL_INTERIOR_MINIMUM_SAMPLES
RESULT_NAME = f"total-calibration-{SAMPLES}-result.json"
CHECKPOINT_NAME = f"total-calibration-{SAMPLES}.json"


def verify(result: Path) -> dict:
    empirical = load_empirical_interior_evidence(result)
    qualified = load_qualified_calibration(result)
    if not empirical.passed or empirical.samples != SAMPLES:
        raise ValueError("The predeclared RC4 empirical guard did not pass")
    if (
        qualified.samples != empirical.samples
        or qualified.result_sha256 != empirical.result_sha256
        or qualified.checkpoint_sha256 != empirical.checkpoint_sha256
    ):
        raise ValueError("RC4 empirical and total-profile receipts disagree")
    return {
        "status": "verified-cached-empirical-observation",
        "samples": empirical.samples,
        "resultSha256": empirical.result_sha256,
        "checkpointSha256": empirical.checkpoint_sha256,
        "falseCertificationBound": "2^-130",
        "populationHypothesisProved": False,
        "rejectionProbabilityBound": None,
    }


def install(source: Path) -> dict:
    source_result = source / RESULT_NAME
    report = verify(source_result)
    destination = CACHED_EMPIRICAL_RESULT.parent
    destination.mkdir(parents=True, exist_ok=True)
    # Check both destinations before writing either one. A previous receipt
    # must never be replaced with a new sample selected after inspection.
    for name in (CHECKPOINT_NAME, RESULT_NAME):
        target = destination / name
        if target.exists() and target.read_bytes() != (source / name).read_bytes():
            raise FileExistsError(
                f"Refusing to replace the predeclared RC4 receipt: {target}"
            )
    for name in (CHECKPOINT_NAME, RESULT_NAME):
        source_bytes = (source / name).read_bytes()
        target = destination / name
        if target.exists():
            continue
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_bytes(source_bytes)
        temporary.replace(target)
    if verify(CACHED_EMPIRICAL_RESULT) != report:
        raise ValueError("Installed RC4 cache failed independent replay")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--install-from",
        type=Path,
        help="directory containing the completed sample and result",
    )
    parser.add_argument(
        "--if-present",
        action="store_true",
        help="allow the one-time receipt to be pending",
    )
    args = parser.parse_args()
    if args.install_from is not None:
        report = install(args.install_from)
    elif CACHED_EMPIRICAL_RESULT.exists():
        report = verify(CACHED_EMPIRICAL_RESULT)
    elif args.if_present:
        if CACHED_EMPIRICAL_RESULT.with_name(CHECKPOINT_NAME).exists():
            parser.error("partial cached RC4 receipt: checkpoint without result")
        report = {"status": "pending-one-time-sample", "samples": SAMPLES}
    else:
        parser.error("no cached RC4 receipt yet; use --if-present or --install-from")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
