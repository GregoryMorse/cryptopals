"""Restore missing Challenge 66 Lean hash certificates with bounded workers.

This deliberately invokes Lean directly: a broad Lake rebuild can schedule
dozens of independent SHA-256 certificates at once and consume much more RAM.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1] / "lean"
OUTPUT = ROOT / ".lake" / "build" / "lib" / "lean"


def build(name: str, lean: str, env: dict[str, str]) -> tuple[str, int, str]:
    result = subprocess.run(
        [lean, "-M2048", "-o", str(OUTPUT / f"{name}.olean"), f"{name}.lean"],
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    return name, result.returncode, result.stdout


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", default=shutil.which("lean"))
    parser.add_argument("--workers", type=int, default=2)
    arguments = parser.parse_args()
    if not arguments.lean or arguments.workers < 1:
        parser.error("provide a Lean executable and at least one worker")

    paths = [
        *(package / ".lake" / "build" / "lib" / "lean"
          for package in sorted((ROOT / ".lake" / "packages").iterdir())
          if package.is_dir()),
        OUTPUT,
    ]
    env = os.environ.copy()
    env["LEAN_PATH"] = os.pathsep.join(str(path) for path in paths)
    missing = [
        f"ConcreteFault66FullHashStage{stage:02d}"
        for stage in range(30)
        if not (OUTPUT / f"ConcreteFault66FullHashStage{stage:02d}.olean").exists()
    ]
    print(f"Restoring {len(missing)} missing stages with {arguments.workers} workers", flush=True)
    failures = []
    with ThreadPoolExecutor(max_workers=arguments.workers) as pool:
        futures = [pool.submit(build, name, arguments.lean, env) for name in missing]
        for future in as_completed(futures):
            name, code, output = future.result()
            print(f"{name}: {'OK' if code == 0 else 'FAILED'}", flush=True)
            if code:
                failures.append(name)
                print(output, flush=True)
    if failures:
        raise SystemExit(f"Failed certificates: {', '.join(failures)}")


if __name__ == "__main__":
    main()
