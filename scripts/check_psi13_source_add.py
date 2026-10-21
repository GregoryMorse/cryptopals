"""Build every Psi-13 Jacobian addition operation before its assembly."""

from __future__ import annotations

import argparse
import subprocess

from check_psi11_ladder import LEAN_DIR, lake_executable

STAGES = 23


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", type=int, default=0)
    args = parser.parse_args()
    if not 0 <= args.start < STAGES:
        parser.error("invalid start stage")
    lake = lake_executable()
    for index in range(args.start, STAGES):
        result = subprocess.run(
            [str(lake), "build", f"SchoofPsi13AddStep{index}"],
            cwd=LEAN_DIR, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
        )
        if result.returncode:
            print(result.stdout, flush=True)
            raise SystemExit(result.returncode)
        print(f"Source addition: checked step {index} / {STAGES - 1}",
              flush=True)
    result = subprocess.run(
        [str(lake), "build", "SchoofPsi13AddFinal"], cwd=LEAN_DIR,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        check=False,
    )
    print(result.stdout, flush=True)
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
