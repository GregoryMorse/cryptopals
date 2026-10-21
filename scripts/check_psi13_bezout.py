"""Build every Psi-13 Bezout coefficient certificate in bounded batches."""

from __future__ import annotations

import argparse
import subprocess

from check_psi11_ladder import LEAN_DIR, lake_executable


STAGES = 56


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--batch-size", type=int, default=2)
    args = parser.parse_args()
    if not 0 <= args.start < STAGES or not 1 <= args.batch_size <= 4:
        parser.error("invalid stage range or batch size")
    lake = lake_executable()
    for start in range(args.start, STAGES, args.batch_size):
        stop = min(start + args.batch_size, STAGES)
        targets = [f"SchoofPsi13CoeffStage{index}"
                   for index in range(start, stop)]
        result = subprocess.run(
            [str(lake), "build", *targets], cwd=LEAN_DIR,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            check=False,
        )
        if result.returncode:
            print(result.stdout, flush=True)
            raise SystemExit(result.returncode)
        print(f"Bezout: checked stages {start}-{stop - 1} / {STAGES - 1}",
              flush=True)
    result = subprocess.run(
        [str(lake), "build", "SchoofPsi13Bezout"], cwd=LEAN_DIR,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        check=False,
    )
    print(result.stdout, flush=True)
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
