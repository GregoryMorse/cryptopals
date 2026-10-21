"""Compile the Psi-17 Frobenius ladder compositions after stage checks.

The block lemmas each import a bounded stage slice. Build them in small
batches so Lake does not start all four ladder families simultaneously.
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


def blocks(kind: str) -> list[str]:
    pattern = re.compile(rf"SchoofPsi17{kind}Block(\d+)\.lean")
    found = []
    for path in LEAN.glob(f"SchoofPsi17{kind}Block*.lean"):
        match = pattern.fullmatch(path.name)
        if match:
            found.append((int(match.group(1)), path.stem))
    found.sort()
    if not found or [number for number, _ in found] != list(range(len(found))):
        raise RuntimeError(f"Missing or nonconsecutive {kind} ladder blocks")
    return [name for _, name in found]


def build(lake: str, names: list[str]) -> None:
    result = subprocess.run(
        [lake, "--log-level=error", "--quiet", "--fail-fast", "build", *names],
        cwd=LEAN,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        print(result.stdout, end="")
        print(result.stderr, end="")
        raise SystemExit(f"Lake build failed: {', '.join(names)}")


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
        names = blocks(kind)
        for start in range(0, len(names), args.batch_size):
            batch = names[start:start + args.batch_size]
            build(args.lake, batch)
            print(f"{kind} blocks: checked {start + len(batch)}/{len(names)}",
                  flush=True)
        build(args.lake, [f"SchoofPsi17{kind}Ladder"])
        print(f"{kind} ladder: checked", flush=True)
    if tuple(args.kinds) == KINDS:
        build(args.lake, ["SchoofPsi17PowerStages"])
        print("All Psi-17 Frobenius power-ladder compositions passed", flush=True)


if __name__ == "__main__":
    main()
