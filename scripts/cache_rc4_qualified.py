"""Verify or install the completed operational RC4 experiment, without sampling.

The saved histogram reproduces recovery, not the uniform-key population law.
H_RC4 and the fresh-key sampling assumptions remain explicit premises.
"""

from __future__ import annotations

import argparse
import json
import sys
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set7.rc4_qualification import load_qualified_calibration  # noqa: E402
from Python.Set7.Solution7_56 import (  # noqa: E402
    REFERENCE_CONDITIONAL_SAMPLE_BUDGET,
    REFERENCE_TABLE_SHA256,
)
from scripts.audit_rc4_reference_run import audit  # noqa: E402

CACHE = ROOT / "data/rc4_qualified_56"
CALIBRATION_SAMPLES = 53_687_091_200
CALIBRATION_HASH = "ef5012bd41df0ed589abeeac8e8ab80ff5c1b4d6fbb0c604b96afb781966b8ea"
ATTACK_STEM = (
    f"reference-qualified-{REFERENCE_CONDITIONAL_SAMPLE_BUDGET}-{CALIBRATION_HASH}"
)
FILES = (
    f"total-calibration-{CALIBRATION_SAMPLES}.json",
    f"total-calibration-{CALIBRATION_SAMPLES}-result.json",
    f"{ATTACK_STEM}.json",
    f"{ATTACK_STEM}-result.json",
)


def experiment(folder: Path) -> dict:
    """Recompute calibration guards, all byte decisions and every saved margin."""
    receipt = load_qualified_calibration(folder / FILES[1])
    if receipt.result_sha256 != CALIBRATION_HASH:
        raise ValueError("The recorded operational calibration has changed")
    result = audit(
        folder / FILES[2],
        folder / FILES[3],
        calibration_result_path=folder / FILES[1],
    )
    if not (
        result["status"] == "complete"
        and result["scoredPositions"] == 30
        and result["scoredPositionsWithMarginCertificate"] == 30
        and result["matchesKnownCookie"] is True
        and result["calibrationReceiptMatches"] is True
        and result["crossLanguageResultMatches"] is True
    ):
        raise ValueError("The recorded RC4 recovery is incomplete or incorrect")
    return {
        "scope": "Cached operational experiment; no new sampling or population proof",
        "calibrationSamples": receipt.samples,
        "attackQueries": result["completedQueries"],
        "candidateHex": result["candidateHex"],
        "certifiedByteMargins": result["scoredPositionsWithMarginCertificate"],
        "referenceSha256": REFERENCE_TABLE_SHA256,
        "files": {
            name: sha256((folder / name).read_bytes()).hexdigest() for name in FILES
        },
        "populationHypothesis": "RC4ScoreMomentTotal.H_RC4",
        "populationHypothesisProved": False,
        "conditionalTotalFailureBound": "3*2^-130 < 2^-128",
        "conditionalFailureIncludes": [
            "calibration-rejection",
            "wrong-cookie",
            "missing-margin",
        ],
        "samplingAssumptions": [
            "independent-uniform-128-bit-keys-per-query",
            "independent-calibration-and-attack-samples",
        ],
        "unconditionalFailureBoundCertified": False,
    }


def verify(folder: Path = CACHE) -> dict:
    expected = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    for name in FILES:
        if sha256((folder / name).read_bytes()).hexdigest() != expected["files"][name]:
            raise ValueError(f"RC4 cached file hash mismatch: {name}")
    actual = experiment(folder)
    if actual != expected:
        raise ValueError("RC4 cache manifest disagrees with the recomputed experiment")
    return actual


def install(source: Path) -> dict:
    report = experiment(source)
    payloads = {name: (source / name).read_bytes() for name in FILES}
    payloads["manifest.json"] = (json.dumps(report, indent=2) + "\n").encode()
    CACHE.mkdir(parents=True, exist_ok=True)
    for name, content in payloads.items():
        target = CACHE / name
        if target.exists() and target.read_bytes() != content:
            raise FileExistsError(
                f"Refusing to replace the recorded RC4 experiment: {target}"
            )
    for name, content in payloads.items():
        target = CACHE / name
        if not target.exists():
            target.write_bytes(content)
    return verify()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install-from", type=Path)
    args = parser.parse_args()
    report = install(args.install_from) if args.install_from else verify()
    print(
        json.dumps(
            {
                "status": "verified-cached-qualified-recovery",
                "calibrationSamples": report["calibrationSamples"],
                "attackQueries": report["attackQueries"],
                "certifiedByteMargins": report["certifiedByteMargins"],
                "populationHypothesisProved": False,
                "conditionalTotalFailureBound": report["conditionalTotalFailureBound"],
            }
        )
    )


if __name__ == "__main__":
    main()
