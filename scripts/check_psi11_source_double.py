"""Kernel-check the isolated Psi-11 first-doubling intermediates."""

from __future__ import annotations

from pathlib import Path
import subprocess
import argparse

from check_psi11_ladder import lake_executable
from generate_psi11_source_double_checks import operations


LEAN_DIR = Path(__file__).resolve().parents[1] / "lean"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", nargs="?", choices=("First", "Two"),
                        default="First")
    args = parser.parse_args()
    ops = operations(args.kind)
    lake = lake_executable()
    for index, (name, _) in enumerate(ops, 1):
        target = f"SchoofPsi11Source{name}"
        result = subprocess.run(
            [str(lake), "build", target], cwd=LEAN_DIR,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            check=False,
        )
        if result.returncode:
            print(result.stdout, flush=True)
            raise SystemExit(result.returncode)
        print(f"Checked {args.kind} doubling {index}/{len(ops)}: {name}",
              flush=True)


if __name__ == "__main__":
    main()
