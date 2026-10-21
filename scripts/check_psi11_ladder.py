"""Build dense Schoof auxiliary-prime certificates in bounded batches.

Each generated stage checks one polynomial product. Keeping batches small
avoids launching hundreds of memory-capped Lean processes at once.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
LEAN_DIR = ROOT / "lean"
COUNTS = {"X": 178, "YRatio": 176, "XSquare": 178, "YConjugate": 178}


def lake_executable() -> Path:
    version = "leanprover--lean4---v4.35.0-rc3"
    local = Path.home() / ".elan" / "toolchains" / version / "bin" / "lake.exe"
    if local.is_file():
        return local
    raise FileNotFoundError(
        f"Lean 4.35.0-rc3 Lake is required; expected {local}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=COUNTS)
    parser.add_argument("--ell", type=int, choices=(11, 13), default=11)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--stop", type=int)
    parser.add_argument("--batch-size", type=int, default=2)
    args = parser.parse_args()
    stop = COUNTS[args.kind] if args.stop is None else args.stop
    if not 0 <= args.start < stop <= COUNTS[args.kind]:
        parser.error("stage range is outside the selected ladder")
    if not 1 <= args.batch_size <= 4:
        parser.error("batch size must be between 1 and 4")

    lake = lake_executable()
    prefix = f"SchoofPsi{args.ell}"
    for begin in range(args.start, stop, args.batch_size):
        end = min(begin + args.batch_size, stop)
        targets = [f"{prefix}{args.kind}Stage{i}"
                   for i in range(begin, end)]
        result = subprocess.run(
            [str(lake), "build", *targets], cwd=LEAN_DIR,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            check=False,
        )
        if result.returncode:
            print(result.stdout, flush=True)
            raise SystemExit(result.returncode)
        print(f"{args.kind}: checked stages {begin}-{end - 1} / "
              f"{COUNTS[args.kind] - 1}", flush=True)

    if stop != COUNTS[args.kind]:
        return
    for index in range((COUNTS[args.kind] + 15) // 16):
        target = f"{prefix}{args.kind}Block{index}"
        result = subprocess.run(
            [str(lake), "build", target], cwd=LEAN_DIR,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            check=False,
        )
        if result.returncode:
            print(result.stdout, flush=True)
            raise SystemExit(result.returncode)
        print(f"{args.kind}: checked boundary block {index}", flush=True)

    result = subprocess.run(
        [str(lake), "build", f"{prefix}{args.kind}Ladder"],
        cwd=LEAN_DIR, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, check=False,
    )
    print(result.stdout, flush=True)
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
