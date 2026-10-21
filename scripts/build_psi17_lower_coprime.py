"""Build the Ψ₁₇ versus Ψ₈·Ψ₉ coprimality certificate sequentially."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess

from build_psi17_bezout import lake_executable
from generate_psi17_lower_coprime import BOUND, CHUNK, PREFIX, endpoints

LEAN = Path(__file__).resolve().parents[1] / "lean"


def build(lake: str, target: str) -> None:
    print(f"Checking {target}", flush=True)
    subprocess.run([lake, "--fail-fast", "build", target],
                   cwd=LEAN, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-stage", type=int, default=0)
    args = parser.parse_args()
    lake = lake_executable()
    build(lake, f"{PREFIX}Product")
    count = (BOUND + CHUNK - 1) // CHUNK
    for stage in endpoints(count):
        if stage >= args.from_stage:
            build(lake, f"{PREFIX}CoeffStage{stage}")
    build(lake, f"{PREFIX}Coprime")
    build(lake, f"{PREFIX}Root")
    build(lake, f"Audit{PREFIX}Root")
    build(lake, "SchoofPsi17GeometricRoot")
    build(lake, "AuditSchoofPsi17GeometricRoot")
    build(lake, "SchoofPsi17EightZ")
    build(lake, "AuditSchoofPsi17EightZ")


if __name__ == "__main__":
    main()
