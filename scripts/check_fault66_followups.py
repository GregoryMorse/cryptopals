"""Check classifier and accepted-scan receipts as full traces become available.

Run beside ``check_fault66_full_runs.py``. Registration is left to a single
final pass so concurrent checkers never write ``lakefile.toml`` together.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", type=int, choices=range(30), required=True)
    parser.add_argument("--through", type=int, choices=range(30), required=True)
    parser.add_argument("--wait-seconds", type=int, default=900)
    args = parser.parse_args()
    if args.start > args.through:
        parser.error("--start must not exceed --through")
    for stage in range(args.start, args.through + 1):
        source = LEAN / f"ConcreteFault66FullRunStage{stage:02d}.lean"
        audit = LEAN / ".lake/build/lib/lean" / (
            f"AuditSet8ConcreteFault66FullRunStage{stage:02d}.olean"
        )
        deadline = time.monotonic() + args.wait_seconds
        while (not source.is_file() or not audit.is_file() or
               audit.stat().st_mtime_ns < source.stat().st_mtime_ns):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"full-run audit for stage {stage:02d} is absent")
            time.sleep(5)
        for checker in ("check_fault66_classifiers.py",
                        "check_fault66_acceptance.py"):
            subprocess.run(
                [sys.executable, str(ROOT / "scripts" / checker),
                 "--start", str(stage), "--through", str(stage),
                 "--write", "--no-register"],
                cwd=ROOT, check=True,
            )
        print(f"stage {stage:02d}: full accepted step checked", flush=True)


if __name__ == "__main__":
    main()
