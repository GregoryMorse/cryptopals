"""Build the published-curve 8P X certificate stages sequentially."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess

from build_psi17_bezout import lake_executable

LEAN = Path(__file__).resolve().parents[1] / "lean"
STAGES = 16


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-stage", type=int, default=0)
    args = parser.parse_args()
    lake = lake_executable()
    for target in ["SchoofPsi17FourClassical", "SchoofPsi17EightXData", *(
        f"SchoofPsi17EightXStep{i}"
        for i in range(args.from_stage, STAGES)
    ), "SchoofPsi17EightXFinal", "AuditSchoofPsi17EightX",
        "SchoofPsi17EightXMeaning", "AuditSchoofPsi17EightXMeaning",
        "SchoofPsi17EightGroup", "AuditSchoofPsi17EightGroup",
        "SchoofPsi17NineZ", "AuditSchoofPsi17NineZ"]:
        print(f"Checking {target}", flush=True)
        subprocess.run([lake, "--fail-fast", "build", target],
                       cwd=LEAN, check=True)


if __name__ == "__main__":
    main()
