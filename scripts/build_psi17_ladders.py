"""Compile all Psi-17 Frobenius ladder checks in bounded batches.

Lake has no job-count switch in this toolchain. Small explicit batches avoid
launching hundreds of independent, memory-intensive Lean processes at once.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
KINDS = ("X", "YRatio", "XSquare", "YConjugate")


def stages(kind: str) -> list[str]:
    pattern = re.compile(rf"SchoofPsi17{kind}Stage(\d+)\.lean")
    found = []
    for path in LEAN.glob(f"SchoofPsi17{kind}Stage*.lean"):
        match = pattern.fullmatch(path.name)
        if match:
            found.append((int(match.group(1)), path.stem))
    found.sort()
    if [number for number, _ in found] != list(range(len(found))):
        raise RuntimeError(f"Nonconsecutive {kind} ladder stages")
    return [name for _, name in found]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lake", default=shutil.which("lake"))
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--kinds", nargs="+", choices=KINDS, default=KINDS)
    args = parser.parse_args()
    if not args.lake:
        parser.error("Lake was not found; pass --lake PATH")
    if args.batch_size < 1 or args.batch_size > 4:
        parser.error("--batch-size must be between 1 and 4")
    for kind in args.kinds:
        names = stages(kind)
        if not names:
            raise RuntimeError(f"No generated {kind} stages")
        for start in range(0, len(names), args.batch_size):
            batch = names[start:start + args.batch_size]
            result = subprocess.run(
                [args.lake, "--log-level=error", "--quiet", "--fail-fast",
                 "build", *batch], cwd=LEAN, capture_output=True, text=True,
                check=False,
            )
            if result.returncode:
                print(result.stdout, end="")
                print(result.stderr, end="")
                raise SystemExit(f"Build failed in {kind} stages "
                                 f"{start}-{start + len(batch) - 1}")
            print(f"{kind}: checked {start + len(batch)}/{len(names)}", flush=True)
    print("All generated Psi-17 Frobenius ladder product checks passed")


if __name__ == "__main__":
    main()
