"""Build the Psi-17 coefficient certificate in bounded-memory groups.

Lake schedules independent targets concurrently. The coefficient groups are
mathematically independent, but compiling all of them at once can exhaust RAM.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import os
import subprocess

from generate_psi17_bezout import (
    CHUNK_SIZE, COEFFICIENT_BOUND, group_endpoints,
)

LEAN = Path(__file__).resolve().parents[1] / "lean"


def lake_executable() -> str:
    toolchain = (LEAN / "lean-toolchain").read_text(encoding="utf-8").strip()
    install = toolchain.replace("/", "--").replace(":", "---")
    binary = Path.home() / ".elan" / "toolchains" / install / "bin" / (
        "lake.exe" if os.name == "nt" else "lake")
    return str(binary) if binary.is_file() else "lake"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-stage", type=int, default=0,
                        help="resume at the group containing this stage")
    args = parser.parse_args()
    stage_count = (COEFFICIENT_BOUND + CHUNK_SIZE - 1) // CHUNK_SIZE
    lake = lake_executable()
    for stage in group_endpoints(stage_count):
        if stage < args.from_stage:
            continue
        target = f"SchoofPsi17CoeffStage{stage}"
        print(f"Checking {target}", flush=True)
        subprocess.run([lake, "--fail-fast", "build", target],
                       cwd=LEAN, check=True)
    for target in ("SchoofPsi17Count", "AuditSchoofPsi17Count",
                   "AuditSchoofPsi17Initial",
                   "AuditSchoofPsi17Exceptional"):
        print(f"Checking {target}", flush=True)
        subprocess.run([lake, "--fail-fast", "build", target],
                       cwd=LEAN, check=True)


if __name__ == "__main__":
    main()
