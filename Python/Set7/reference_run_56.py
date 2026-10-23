"""Resumable, cross-language fixed-reference RC4 cookie experiment."""

import argparse
import json
import os
import sys
import time
from hashlib import sha256
from pathlib import Path

from Python.Set7.rc4_qualification import (
    cached_empirical_result_path,
    load_qualified_calibration,
)
from Python.Set7.Solution7_56 import (
    COOKIE,
    REFERENCE_CONDITIONAL_SAMPLE_BUDGET,
    REFERENCE_TABLE_SHA256,
    Z16_INDEX,
    Z32_INDEX,
    Rc4CookieOracle,
    reference_counts,
    reference_integer_likelihood_margin_manual,
    reference_observed_guard,
)

RUNS = 16
CHECKPOINT_INTERVAL = 1_000_000


def _replace_with_retry(source: Path, destination: Path) -> None:
    for attempt in range(100):
        try:
            os.replace(source, destination)
            return
        except OSError as error:
            if (
                os.name != "nt"
                or getattr(error, "winerror", None) not in (5, 32, 33)
                or attempt == 99
            ):
                raise
            time.sleep(0.1)


def _write_atomically(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(content)
    _replace_with_retry(temporary, path)


def _validate(state: dict, samples: int, length: int) -> None:
    second_runs = max(0, length - 16)
    if (
        state.get("Version") != 1
        or state.get("SamplesPerAlignment") != samples
        or state.get("CookieLength") != length
        or state.get("ReferenceSha256") != REFERENCE_TABLE_SHA256
    ):
        raise ValueError("RC4 checkpoint metadata mismatch")
    completed = state.get("Completed")
    first = state.get("Z16")
    second = state.get("Z32")
    if not (
        isinstance(completed, list)
        and len(completed) == RUNS
        and isinstance(first, list)
        and len(first) == RUNS
        and isinstance(second, list)
        and len(second) == second_runs
    ):
        raise ValueError("RC4 checkpoint layout mismatch")
    for run, count in enumerate(completed):
        if type(count) is not int or not 0 <= count <= samples:
            raise ValueError("Invalid RC4 checkpoint sample count")
        rows = [first[run]] + ([second[run]] if run < second_runs else [])
        for row in rows:
            if (
                not isinstance(row, list)
                or len(row) != 256
                or any(type(value) is not int or value < 0 for value in row)
                or sum(row) != count
            ):
                raise ValueError("Invalid RC4 histogram checkpoint")


def _load_checkpoint(path: Path, samples: int, length: int) -> dict | None:
    """Recover a valid, strictly newer atomic-save temporary if present."""
    temporary = path.with_name(path.name + ".tmp")

    def valid_state(candidate: Path) -> dict | None:
        if not candidate.exists():
            return None
        try:
            state = json.loads(candidate.read_bytes())
            _validate(state, samples, length)
        except (ValueError, TypeError, KeyError, AttributeError):
            return None
        return state

    main = valid_state(path)
    newer = valid_state(temporary)

    def extends(next_state: dict, prior: dict) -> bool:
        if not all(
            next_count >= prior_count
            for next_count, prior_count in zip(
                next_state["Completed"], prior["Completed"], strict=True
            )
        ):
            return False
        return all(
            next_bin >= prior_bin
            for name in ("Z16", "Z32")
            for next_row, prior_row in zip(next_state[name], prior[name], strict=True)
            for next_bin, prior_bin in zip(next_row, prior_row, strict=True)
        )

    if newer is not None and (
        main is None
        or (extends(newer, main) and sum(newer["Completed"]) > sum(main["Completed"]))
    ):
        _replace_with_retry(temporary, path)
        return newer
    if main is None and path.exists():
        # Preserve the precise corruption diagnosis when no newer valid
        # temporary can recover the checkpoint.
        _validate(json.loads(path.read_bytes()), samples, length)
        raise ValueError("Invalid RC4 checkpoint")
    return main


def run(
    samples: int,
    max_new_queries: int | None = None,
    *,
    output_dir: Path | None = None,
    calibration_result: Path | None = None,
) -> dict:
    if not 1 <= samples <= ((1 << 63) - 2) // RUNS:
        raise ValueError("The RC4 query budget must fit a signed 64-bit counter")
    if max_new_queries is not None and max_new_queries < 1:
        raise ValueError("max_new_queries must be positive")
    if calibration_result is None and samples >= REFERENCE_CONDITIONAL_SAMPLE_BUDGET:
        calibration_result = cached_empirical_result_path()
    receipt = (
        load_qualified_calibration(calibration_result)
        if calibration_result is not None
        else None
    )
    if receipt is not None and samples < REFERENCE_CONDITIONAL_SAMPLE_BUDGET:
        raise ValueError("Qualified RC4 attack needs the full per-alignment budget")
    output_dir = output_dir or Path.cwd() / "outputs" / "7.56"
    stem = (
        f"reference-qualified-{samples}-{receipt.result_sha256}"
        if receipt is not None
        else f"reference-{samples}"
    )
    checkpoint_path = output_dir / f"{stem}.json"
    key16, key32 = reference_counts()  # SHA-256-checked published extract.
    reference_guard_present = reference_observed_guard(
        key16
    ) and reference_observed_guard(key32)
    oracle = Rc4CookieOracle()
    length = len(COOKIE)
    second_runs = length - 16
    state = _load_checkpoint(checkpoint_path, samples, length)
    if state is None:
        state = {
            "Version": 1,
            "SamplesPerAlignment": samples,
            "CookieLength": length,
            "ReferenceSha256": REFERENCE_TABLE_SHA256,
            "Completed": [0] * RUNS,
            "Z16": [[0] * 256 for _ in range(RUNS)],
            "Z32": [[0] * 256 for _ in range(second_runs)],
        }
    _validate(state, samples, length)
    starting_completed = sum(state["Completed"])
    remaining = max_new_queries if max_new_queries is not None else RUNS * samples
    for run_index in range(RUNS):
        prefix = b"A" * (Z16_INDEX - run_index)
        while state["Completed"][run_index] < samples and remaining:
            batch = min(
                CHECKPOINT_INTERVAL, samples - state["Completed"][run_index], remaining
            )
            first = state["Z16"][run_index]
            second = state["Z32"][run_index] if run_index < second_runs else None
            for _ in range(batch):
                ciphertext = oracle.encrypt(prefix)
                first[ciphertext[Z16_INDEX]] += 1
                if second is not None:
                    second[ciphertext[Z32_INDEX]] += 1
            state["Completed"][run_index] += batch
            remaining -= batch
            _write_atomically(checkpoint_path, json.dumps(state).encode("ascii"))
            print(
                f"RC4 reference run {run_index + 1}/{RUNS}: "
                f"{state['Completed'][run_index]:,}/{samples:,} samples saved",
                file=sys.stderr,
            )

    completed = sum(state["Completed"])
    if oracle.queries != completed - starting_completed:
        raise RuntimeError("RC4 oracle query count disagrees with the checkpoint")
    if completed != RUNS * samples:
        return {
            "status": "checkpointed",
            "completedQueries": completed,
            "plannedQueries": RUNS * samples,
            "checkpointPath": str(checkpoint_path),
            "calibrationResultSha256": receipt.result_sha256 if receipt else None,
        }

    scored = [
        reference_integer_likelihood_margin_manual(tuple(row), key16)
        for row in state["Z16"]
    ] + [
        reference_integer_likelihood_margin_manual(tuple(row), key32)
        for row in state["Z32"]
    ]
    candidate = bytes(value for value, _ in scored)
    margin_threshold = 2 * samples * 8193
    certificate_present = all(margin > margin_threshold for _, margin in scored)
    result = {
        "status": (
            "reference-guard-failed"
            if not reference_guard_present
            else "candidate-with-margin-certificate"
            if certificate_present
            else "no-margin-certificate"
        ),
        "sampleCountPerAlignment": samples,
        "sampleQueries": completed,
        "candidateHex": candidate.hex(),
        "candidateAscii": candidate.decode("ascii", errors="replace").replace(
            "\ufffd", "?"
        ),
        "margins": [str(margin) for _, margin in scored],
        "hostMarginThreshold": str(margin_threshold),
        "hostMarginCertificatePresent": certificate_present,
        "matchesKnownCookie": candidate == COOKIE,
        "referenceSha256": REFERENCE_TABLE_SHA256,
        "checkpointSha256": sha256(checkpoint_path.read_bytes()).hexdigest(),
        "conditionalBoundApplies": samples >= REFERENCE_CONDITIONAL_SAMPLE_BUDGET,
        "fixedTableAccuracyProved": False,
        "unconditionalFailureBoundCertified": False,
        "referenceObservedGuardPresent": reference_guard_present,
        "qualifiedCalibration": receipt is not None,
        "calibrationResultSha256": receipt.result_sha256 if receipt else None,
        "calibrationCheckpointSha256": receipt.checkpoint_sha256 if receipt else None,
        "populationHypothesis": "RC4ScoreMomentTotal.Interior" if receipt else None,
        "populationHypothesisProved": False,
        "conditionalTotalFailureBound": (
            "2^-128"
            if receipt is not None and samples >= REFERENCE_CONDITIONAL_SAMPLE_BUDGET
            else None
        ),
        "releasedCandidateHex": (
            candidate.hex()
            if receipt is not None and reference_guard_present and certificate_present
            else None
        ),
    }
    _write_atomically(
        output_dir / f"{stem}-result.json",
        json.dumps(result).encode("ascii"),
    )
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples_per_alignment", type=int)
    parser.add_argument("max_new_queries", type=int, nargs="?")
    parser.add_argument("--calibration-result", type=Path)
    args = parser.parse_args()
    print(
        json.dumps(
            run(
                args.samples_per_alignment,
                args.max_new_queries,
                calibration_result=args.calibration_result,
            )
        )
    )


if __name__ == "__main__":
    main()
