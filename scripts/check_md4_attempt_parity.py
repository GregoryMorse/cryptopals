"""Compare complete one-block Wang/Naito attempts across Lean, Python and C#.

The checked Lean source proves soundness for any selected candidate. This
script is differential evidence about host correspondence, not a formal proof
of Python or C# language semantics.
"""

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, tool_environment, entrypoint
from check_md4_source_parity import seed_blocks, source_words
from check_proof_coverage import lean_path

sys.path.insert(0, str(ROOT))
from Python.Set7.md4_collision import MD4  # noqa: E402


def parse_lean(line: str) -> bytes | None:
    if line == "none":
        return None
    words = [int(word) for word in line.split(",")]
    if len(words) != 16 or any(not 0 <= word < 2**32 for word in words):
        raise AssertionError("Invalid Lean MD4 attempt block")
    return b"".join(word.to_bytes(4, "little") for word in words)


def run(random_count: int, structured_bits: int, batch_size: int, host_model: bool = False) -> None:
    seeds = seed_blocks(random_count, structured_bits)
    environment = tool_environment()
    environment["LEAN_PATH"] = lean_path()
    build = subprocess.run(["dotnet", "build", "--no-restore", "CSharp"],
                           cwd=ROOT, env=environment, capture_output=True, text=True)
    if build.returncode:
        raise RuntimeError(build.stdout + build.stderr)
    found = 0
    for start in range(0, len(seeds), batch_size):
        batch = seeds[start:start + batch_size]
        lean = subprocess.run(
            ["lean", "-M", "2048", "--run", "MD4SourceInterop55.lean",
             "--host-attempt" if host_model else "--attempt", *(source_words(seed) for seed in batch)],
            cwd=ROOT / "lean", env=environment, capture_output=True, text=True,
        )
        if lean.returncode:
            raise RuntimeError(lean.stdout + lean.stderr)
        csharp = subprocess.run(
            ["dotnet", "run", "--no-build", "--no-restore", "--project", "CSharp",
             "--", "--md4-source-interop", "--attempt", *(seed.hex() for seed in batch)],
            cwd=ROOT, env=environment, capture_output=True, text=True,
        )
        if csharp.returncode:
            raise RuntimeError(csharp.stdout + csharp.stderr)
        lean_lines, csharp_lines = lean.stdout.splitlines(), csharp.stdout.splitlines()
        if len(lean_lines) != len(batch) or len(csharp_lines) != len(batch):
            raise AssertionError("Attempt result count mismatch")
        for offset, (seed, lean_line, csharp_line) in enumerate(
            zip(batch, lean_lines, csharp_lines, strict=True)
        ):
            modeled = parse_lean(lean_line)
            python = MD4.wangsAttack(seed, True, True)
            csharp_result = None if csharp_line == "none" else bytes.fromhex(csharp_line)
            if modeled != python or modeled != csharp_result:
                raise AssertionError(f"Attempt mismatch at input {start + offset}")
            found += modeled is not None
    sources = [
        "Python/Set7/md4_collision.py", "Python/Set7/md4_first_round_repair.py",
        "Python/Set7/md4_path_conditions.py", "Python/Set4/hashes.py",
        "CSharp/Set7/Md4CollisionEngine.cs", "CSharp/Set7/Md4FirstRoundRepair.cs",
        "CSharp/Set7/Md4SourceInterop.cs", "CSharp/Set7/Solution7_55.cs",
        "lean/MD4SourceInterop55.lean", "scripts/check_md4_attempt_parity.py",
    ]
    sources += [str(path.relative_to(ROOT)).replace("\\", "/")
                for path in sorted((ROOT / "lean").glob("MD4Host*.lean"))]
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(), "passed": True,
        "scope": "Differential host regression; general refinement is proved separately in Lean",
        "model": "host-guards-and-reset" if host_model else "original-checked-model",
        "inputs": len(seeds), "candidates": found,
        "inputSha256": sha256(b"".join(seeds)).hexdigest(),
        "sourceSha256": {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources},
    }
    stem = "md4-host-attempt-parity" if host_model else "md4-attempt-parity"
    for folder in (ROOT / "outputs/benchmarks", ROOT / "docs/benchmarks"):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{stem}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Lean/Python/C# attempt parity: {len(seeds)} inputs, {found} candidates; {report['model']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--random", type=int, default=0)
    parser.add_argument("--structured-bits", type=int, default=0)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--host-model", action="store_true", help="Execute the proved host guards/reset model")
    args = parser.parse_args()
    if args.random < 0 or not 0 <= args.structured_bits <= 512 or not 1 <= args.batch_size <= 128:
        parser.error("Invalid sample counts or batch size")
    run(args.random, args.structured_bits, args.batch_size, args.host_model)


if __name__ == "__main__":
    entrypoint(main)
