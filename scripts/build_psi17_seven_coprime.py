"""Build the Ψ₁₇/Ψ₇ coefficient certificate in bounded-memory groups."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess

from build_psi17_bezout import lake_executable
from generate_psi17_seven_coprime import BOUND, CHUNK, PREFIX, endpoints

LEAN = Path(__file__).resolve().parents[1] / "lean"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-stage", type=int, default=0)
    args = parser.parse_args()
    lake = lake_executable()
    targets = [f"{PREFIX}Data", f"{PREFIX}Source"]
    targets += [f"{PREFIX}CoeffStage{i}"
                for i in endpoints((BOUND + CHUNK - 1) // CHUNK)
                if i >= args.from_stage]
    targets += [f"{PREFIX}Coprime", f"{PREFIX}Root",
                f"Audit{PREFIX}Root", "SchoofPsi17NineGroup",
                "AuditSchoofPsi17NineGroup"]
    for target in targets:
        print(f"Checking {target}", flush=True)
        subprocess.run([lake, "--fail-fast", "build", target],
                       cwd=LEAN, check=True)


if __name__ == "__main__":
    main()
