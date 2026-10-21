"""Resume the fresh Challenge 56 attack after total calibration qualifies.

The completed result is conditional on RC4ScoreMomentTotal.Interior and the
fresh-key sampling model. Neither the receipt nor the audit proves that
population premise.
"""

import argparse
import json
import subprocess
import sys
import time
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set7.rc4_moments import EMPIRICAL_INTERIOR_MINIMUM_SAMPLES  # noqa: E402
from Python.Set7.rc4_qualification import (  # noqa: E402
    cached_empirical_result_path,
    load_empirical_interior_evidence,
    load_qualified_calibration,
)
from Python.Set7.Solution7_56 import REFERENCE_CONDITIONAL_SAMPLE_BUDGET  # noqa: E402
from scripts.audit_rc4_reference_run import audit  # noqa: E402

CALIBRATION_SAMPLES = 100 * (1 << 29)
EMPIRICAL_PROTOCOL = "2026-10-17-fixed-2p39-v1"


def preflight_empirical_collector(
    executable: Path, workers: int, output_dir: Path
) -> None:
    """Draw one key and verify the collector preserves the protocol."""
    checkpoint_path = output_dir / (
        f"total-calibration-{EMPIRICAL_INTERIOR_MINIMUM_SAMPLES}.json"
    )
    with (output_dir / "empirical-interior.stdout.log").open("a") as stdout:
        with (output_dir / "empirical-interior.stderr.log").open("a") as stderr:
            subprocess.run(
                [
                    str(executable.resolve()),
                    "--calibrate-rc4-56",
                    str(EMPIRICAL_INTERIOR_MINIMUM_SAMPLES),
                    "1",
                    "--workers",
                    str(workers),
                ],
                cwd=ROOT,
                stdout=stdout,
                stderr=stderr,
                check=True,
            )
    state = json.loads(checkpoint_path.read_bytes())
    if state.get("EmpiricalInteriorProtocol") != EMPIRICAL_PROTOCOL:
        raise RuntimeError(
            "RC4 collector dropped the predeclared empirical protocol marker"
        )


def finish(*, wait: bool, executable: Path, workers: int) -> dict:
    output_dir = ROOT / "outputs" / "7.56"
    calibration_path = cached_empirical_result_path() or (
        output_dir / f"total-calibration-{CALIBRATION_SAMPLES}-result.json"
    )
    if wait:
        print(f"Waiting for {calibration_path}", flush=True)
        deadline = time.monotonic() + 36 * 60 * 60
        while not calibration_path.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("RC4 calibration did not finish within 36 hours")
            time.sleep(60)
    receipt = load_qualified_calibration(calibration_path)
    executable = executable.resolve()
    if not executable.is_file():
        raise FileNotFoundError(f"RC4 attack executable is missing: {executable}")
    assembly = executable.with_suffix(".dll")
    if not assembly.is_file():
        raise FileNotFoundError(f"RC4 attack assembly is missing: {assembly}")
    assembly_sha256 = sha256(assembly.read_bytes()).hexdigest()

    stem = (
        f"reference-qualified-{REFERENCE_CONDITIONAL_SAMPLE_BUDGET}-"
        f"{receipt.result_sha256}"
    )
    checkpoint_path = output_dir / f"{stem}.json"
    result_path = output_dir / f"{stem}-result.json"
    if not result_path.exists():
        print(f"Starting or resuming fresh RC4 attack: {checkpoint_path}", flush=True)
        with (output_dir / "qualified-attack.stdout.log").open("a") as stdout:
            with (output_dir / "qualified-attack.stderr.log").open("a") as stderr:
                subprocess.run(
                    [
                        str(executable),
                        "--run-rc4-56",
                        str(REFERENCE_CONDITIONAL_SAMPLE_BUDGET),
                        "--calibration-result",
                        str(calibration_path),
                        "--workers",
                        str(workers),
                    ],
                    cwd=ROOT,
                    stdout=stdout,
                    stderr=stderr,
                    check=True,
                )
    if not result_path.exists():
        raise RuntimeError("RC4 attack stopped without a completed result")
    checked = audit(
        checkpoint_path, result_path, calibration_result_path=calibration_path
    )
    result = json.loads(result_path.read_bytes())
    report = {
        "status": "released" if result["releasedCandidateHex"] else "no-release",
        "populationHypothesis": "RC4ScoreMomentTotal.Interior",
        "populationHypothesisProved": False,
        "conditionalTotalFailureBound": "2^-128",
        "calibrationResultSha256": receipt.result_sha256,
        "calibrationCheckpointSha256": receipt.checkpoint_sha256,
        "attackResultPath": str(result_path),
        "attackAssemblySha256": assembly_sha256,
        "releasedCandidateHex": result["releasedCandidateHex"],
        "independentAudit": checked,
    }
    report_path = output_dir / f"{stem}-audit.json"
    temporary = report_path.with_name(report_path.name + ".tmp")
    temporary.write_text(json.dumps(report, indent=2), encoding="utf-8")
    temporary.replace(report_path)
    print(f"RC4 independent audit saved: {report_path}", flush=True)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wait", action="store_true")
    parser.add_argument(
        "--empirical-after",
        action="store_true",
        help="after the attack audit, resume the independent 2^39-key test",
    )
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument(
        "--executable",
        type=Path,
        default=ROOT
        / "CSharp"
        / "bin"
        / "Debug"
        / "net10.0"
        / "Cryptopals.Education.exe",
    )
    args = parser.parse_args()
    if not 1 <= args.workers <= 32:
        parser.error("workers must be between 1 and 32")
    report = finish(wait=args.wait, executable=args.executable, workers=args.workers)
    if args.empirical_after:
        output_dir = ROOT / "outputs" / "7.56"
        empirical_path = cached_empirical_result_path()
        if empirical_path is None:
            preflight_empirical_collector(args.executable, args.workers, output_dir)
            with (output_dir / "empirical-interior.stdout.log").open("a") as stdout:
                with (output_dir / "empirical-interior.stderr.log").open("a") as stderr:
                    subprocess.run(
                        [
                            str(args.executable.resolve()),
                            "--calibrate-rc4-56",
                            str(EMPIRICAL_INTERIOR_MINIMUM_SAMPLES),
                            "--workers",
                            str(args.workers),
                        ],
                        cwd=ROOT,
                        stdout=stdout,
                        stderr=stderr,
                        check=True,
                    )
            empirical_path = output_dir / (
                f"total-calibration-{EMPIRICAL_INTERIOR_MINIMUM_SAMPLES}-result.json"
            )
        evidence = load_empirical_interior_evidence(empirical_path)
        empirical_report = {
            "status": "passed" if evidence.passed else "rejected",
            "sampleQueries": evidence.samples,
            "predeclaredProtocol": "2026-10-17-fixed-2p39-v1",
            "resultSha256": evidence.result_sha256,
            "checkpointSha256": evidence.checkpoint_sha256,
            "failedShifts": evidence.failed_shifts,
            "populationHypothesis": "RC4ScoreMomentTotal.Interior",
            "populationHypothesisProved": False,
            "falseCertificationBound": "2^-130" if evidence.passed else None,
            "jointPassAndRecoveryFailureBound": "2^-128" if evidence.passed else None,
            "rejectionProbabilityBound": None,
            "samplingAssumptions": [
                "independent-uniform-128-bit-keys-per-query",
                "empirical-sample-independent-of-fixed-reference-table",
                "empirical-sample-independent-of-calibration-and-attack",
            ],
        }
        report_path = output_dir / "empirical-interior-audit.json"
        temporary = report_path.with_name(report_path.name + ".tmp")
        temporary.write_text(json.dumps(empirical_report, indent=2), encoding="utf-8")
        temporary.replace(report_path)
        print(f"RC4 empirical evidence audited: {report_path}", flush=True)
    if report["status"] != "released":
        raise SystemExit("RC4 attack was audited but did not release a candidate")


if __name__ == "__main__":
    main()
