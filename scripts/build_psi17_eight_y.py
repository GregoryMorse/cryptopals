"""Build the 97 eighth-Y coefficient obligations one Lean process at a time."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess

from build_psi17_bezout import lake_executable

LEAN = Path(__file__).resolve().parents[1] / "lean"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-stage", type=int, default=0)
    parser.add_argument("--through-stage", type=int, default=32)
    parser.add_argument("--max-stage", type=int, default=32)
    parser.add_argument("--target-prefix", default="SchoofPsi17EightYCoeffStage")
    args = parser.parse_args()
    if not 0 <= args.from_stage <= args.through_stage <= args.max_stage:
        raise SystemExit("expected 0 <= from-stage <= through-stage <= max-stage")
    lake = lake_executable()
    for stage in range(args.from_stage, args.through_stage + 1):
        target = f"{args.target_prefix}{stage}"
        print(f"Checking {target}", flush=True)
        result = subprocess.run([lake, "--fail-fast", "build", target],
                                cwd=LEAN, text=True, capture_output=True)
        if result.returncode:
            print(result.stdout, flush=True)
            print(result.stderr, flush=True)
            raise SystemExit(result.returncode)
        print(f"Built {target}", flush=True)


if __name__ == "__main__":
    main()
