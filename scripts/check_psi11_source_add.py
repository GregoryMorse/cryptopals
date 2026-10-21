"""Kernel-check isolated Psi-11 Jacobian addition intermediates."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess

from check_psi11_ladder import lake_executable
from generate_psi11_source_add_checks import operations


LEAN_DIR = Path(__file__).resolve().parents[1] / "lean"
POINTS = {
    "Candidate": ("first", "firstDoubled"),
    "Three": ("origin", "two"),
    "Seven": ("three", "four"),
    "Target": ("second", "seven"),
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=POINTS)
    parser.add_argument("--start", type=int, default=0)
    args = parser.parse_args()
    suffixes = [suffix for suffix, _ in
                operations(args.kind, *POINTS[args.kind])]
    if not 0 <= args.start < len(suffixes):
        parser.error("stage range is outside the certificate")
    lake = lake_executable()
    for index in range(args.start, len(suffixes)):
        suffix = suffixes[index]
        target = f"SchoofPsi11Source{args.kind}{suffix}"
        result = subprocess.run(
            [str(lake), "build", target], cwd=LEAN_DIR,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            check=False,
        )
        if result.returncode:
            print(result.stdout, flush=True)
            raise SystemExit(result.returncode)
        print(f"Checked {args.kind} addition {index + 1}/{len(suffixes)}: "
              f"{suffix}", flush=True)
    aggregate = f"SchoofPsi11Source{args.kind}Add"
    result = subprocess.run(
        [str(lake), "build", aggregate], cwd=LEAN_DIR,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        check=False,
    )
    print(result.stdout, flush=True)
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
