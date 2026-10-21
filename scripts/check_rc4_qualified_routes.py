"""Cross-language smoke for binding a fresh-calibration receipt to Challenge 56.

The fabricated count rows are a control-flow fixture, not evidence of fresh
uniform keys or of the RC4 population hypothesis.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set7.rc4_qualification import load_qualified_calibration  # noqa: E402
from Python.Set7.reference_run_56 import run  # noqa: E402
from Python.Set7.Solution7_56 import (  # noqa: E402
    REFERENCE_CONDITIONAL_SAMPLE_BUDGET,
    REFERENCE_TABLE_SHA256,
    reference_counts,
)
from scripts.audit_rc4_reference_run import audit  # noqa: E402


def main() -> None:
    (ROOT / "tmp").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="rc4-qualified-", dir=ROOT / "tmp"
    ) as folder:
        work = Path(folder)
        # Double the pinned histogram solely as a synthetic control-flow
        # fixture: the total-profile minimum exceeds the original 2^45 rows.
        samples = 1 << 46
        reference_z16, reference_z32 = reference_counts()
        z16 = [2 * count for count in reference_z16]
        z32 = [2 * count for count in reference_z32]
        checkpoint_path = work / f"total-calibration-{samples}.json"
        checkpoint_path.write_bytes(
            json.dumps(
                {
                    "Version": 1,
                    "Samples": samples,
                    "ReferenceSha256": REFERENCE_TABLE_SHA256,
                    "Completed": samples,
                    "Z16": z16,
                    "Z32": z32,
                }
            ).encode("ascii")
        )
        result_path = work / f"total-calibration-{samples}-result.json"
        result_path.write_bytes(
            json.dumps(
                {
                    "status": "observed-guard-passed",
                    "sampleQueries": samples,
                    "totalProfileBudgetMet": True,
                    "observedGuardPassed": True,
                    "empiricalInteriorProtocolPredeclared": False,
                    "failedShifts": [[], []],
                    "referenceSha256": REFERENCE_TABLE_SHA256,
                    "checkpointSha256": sha256(
                        checkpoint_path.read_bytes()
                    ).hexdigest(),
                    "populationHypothesis": "RC4ScoreMomentTotal.Interior",
                    "populationHypothesisProved": False,
                    "samplingAssumptions": [
                        "independent-uniform-128-bit-keys-per-query",
                        "independent-calibration-and-attack-samples",
                    ],
                    "conditionalTotalFailureBound": "2^-128",
                    "conditionalFailureIncludes": [
                        "calibration-rejection",
                        "wrong-cookie",
                        "missing-margin",
                    ],
                    "acceptedBadMeanBound": "2^-130",
                    "unconditionalFailureBoundCertified": False,
                }
            ).encode("ascii")
        )
        receipt = load_qualified_calibration(result_path)
        python_result = run(
            REFERENCE_CONDITIONAL_SAMPLE_BUDGET,
            1,
            output_dir=work / "python",
            calibration_result=result_path,
        )
        assert python_result["status"] == "checkpointed"
        assert python_result["completedQueries"] == 1
        assert python_result["calibrationResultSha256"] == receipt.result_sha256
        expected_stem = (
            f"reference-qualified-{REFERENCE_CONDITIONAL_SAMPLE_BUDGET}-"
            f"{receipt.result_sha256}"
        )
        assert Path(python_result["checkpointPath"]).stem == expected_stem

        build = work / "build"
        subprocess.run(
            [
                "dotnet",
                "build",
                str(ROOT / "CSharp" / "Cryptopals.Education.csproj"),
                "--no-restore",
                "-v:q",
                f"-p:OutputPath={build}/",
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        executable = build / "Cryptopals.Education.exe"
        csharp = subprocess.run(
            [
                str(executable),
                "--run-rc4-56",
                str(REFERENCE_CONDITIONAL_SAMPLE_BUDGET),
                "8",
                "--calibration-result",
                str(result_path),
                "--workers",
                "4",
            ],
            cwd=work,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        csharp_result = json.loads(csharp.stdout)
        assert csharp_result["status"] == "checkpointed"
        assert csharp_result["completedQueries"] == 8
        assert csharp_result["calibrationResultSha256"] == receipt.result_sha256
        assert Path(csharp_result["checkpointPath"]).stem == expected_stem
        assert audit(Path(csharp_result["checkpointPath"]))["completedQueries"] == 8

        original_receipt = result_path.read_bytes()
        claimed_empirical = json.loads(original_receipt)
        claimed_empirical["empiricalInteriorProtocolPredeclared"] = True
        claimed_empirical["samplingAssumptions"].append(
            "empirical-interior-samples-independent-of-fixed-reference-table"
        )
        result_path.write_bytes(json.dumps(claimed_empirical).encode("ascii"))
        try:
            load_qualified_calibration(result_path)
        except ValueError:
            pass
        else:
            raise AssertionError("Python accepted an unsupported empirical claim")
        rejected_claim = subprocess.run(
            [str(executable), "--run-rc4-56",
             str(REFERENCE_CONDITIONAL_SAMPLE_BUDGET), "1",
             "--calibration-result", str(result_path), "--workers", "4"],
            cwd=work, capture_output=True, text=True, timeout=30,
        )
        assert rejected_claim.returncode == 2, "C# accepted an unsupported empirical claim"
        result_path.write_bytes(original_receipt)

        result_path.write_bytes(
            result_path.read_bytes().replace(
                b'"observedGuardPassed": true', b'"observedGuardPassed": false'
            )
        )
        try:
            load_qualified_calibration(result_path)
        except ValueError:
            pass
        else:
            raise AssertionError("Python accepted a failed calibration receipt")
        rejected = subprocess.run(
            [
                str(executable),
                "--run-rc4-56",
                str(REFERENCE_CONDITIONAL_SAMPLE_BUDGET),
                "1",
                "--calibration-result",
                str(result_path),
                "--workers",
                "4",
            ],
            cwd=work,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert rejected.returncode == 2, "C# accepted a failed calibration receipt"
        assert "RC4 calibration rejected" in rejected.stderr
    print("PASS: Python/C# qualified RC4 routes bind receipts and reject tampering")


if __name__ == "__main__":
    main()
