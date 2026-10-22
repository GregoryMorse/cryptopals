"""Compare the corrected-source stage boundaries in Lean, Python, C#.

This is differential evidence for host-to-model refinement, not a formal
proof of Python runtime semantics or a sampler probability bound.
"""

import argparse
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set7.md4_collision import MD4  # noqa: E402
from _common import tool_environment  # noqa: E402
from check_proof_coverage import lean_path  # noqa: E402


def source_words(block: bytes) -> str:
    return ",".join(str(int.from_bytes(block[index:index + 4], "little"))
                    for index in range(0, 64, 4))


STAGES = ("first_round", "after_a5", "before_c5",
          "c5_25", "c5_26", "c5_28", "c5_29", "c5_30", "after_c5",
          "b5_28", "b5_29", "after_b5",
          "after_a6", "after_d6", "after_c6")


def python_stages(block: bytes) -> list[tuple[str, bytes]]:
    observed: list[tuple[str, bytes]] = []

    def observe(stage: str, value: bytes) -> None:
        if stage != "fallback":
            observed.append((stage, value))

    MD4.wangsAttack(block, True, True, stage_observer=observe)
    if tuple(stage for stage, _ in observed) != STAGES:
        raise AssertionError("Python source stage sequence differs")
    return observed


def lean_stages(line: str) -> list[tuple[str, bytes]]:
    observed = []
    for field in line.split("|"):
        stage, encoded = field.split(":", 1)
        words = [int(word) for word in encoded.split(",")]
        if len(words) != 16 or any(not 0 <= word < 2**32 for word in words):
            raise AssertionError("Invalid Lean source stage block")
        observed.append((stage, b"".join(word.to_bytes(4, "little") for word in words)))
    if tuple(stage for stage, _ in observed) != STAGES:
        raise AssertionError("Lean source stage sequence differs")
    return observed


def csharp_stages(line: str) -> list[tuple[str, bytes]]:
    observed = [(stage, bytes.fromhex(encoded))
                for stage, encoded in (field.split(":", 1) for field in line.split("|"))]
    if tuple(stage for stage, _ in observed) != STAGES or any(len(block) != 64 for _, block in observed):
        raise AssertionError("C# source stage sequence differs")
    return observed


def seed_blocks(random_count: int, structured_bits: int) -> list[bytes]:
    rng = random.Random(0x55A55A)
    seeds = [bytes(64), bytes([255]) * 64,
             bytes([0xAA, 0x55]) * 32, bytes(range(64))]
    for bit in range(structured_bits):
        one = (1 << bit).to_bytes(64, "little")
        seeds.extend((one, bytes(value ^ 255 for value in one)))
    seeds.extend(rng.randbytes(64) for _ in range(random_count))
    return seeds


def run(random_count: int, structured_bits: int, batch_size: int) -> None:
    seeds = seed_blocks(random_count, structured_bits)
    correction_outcomes = {stage: [0, 0] for stage in STAGES[3:12]}
    environment = tool_environment()
    environment["LEAN_PATH"] = lean_path()
    subprocess.run(["dotnet", "build", "--no-restore", "CSharp"],
                   cwd=ROOT, env=environment,
                   text=True, capture_output=True, check=True)
    for start in range(0, len(seeds), batch_size):
        batch = seeds[start:start + batch_size]
        result = subprocess.run(
            ["lean", "-M", "2048", "--run", "MD4SourceInterop55.lean",
             "--stages", *(source_words(seed) for seed in batch)],
            cwd=ROOT / "lean", env=environment,
            text=True, capture_output=True,
        )
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        if len(lines) != len(batch):
            raise AssertionError(f"Lean returned {len(lines)} of {len(batch)} blocks")
        csharp = subprocess.run(
            ["dotnet", "run", "--no-build", "--no-restore", "--project", "CSharp",
             "--", "--md4-source-interop", "--stages", *(seed.hex() for seed in batch)],
            cwd=ROOT, env=environment,
            text=True, capture_output=True,
        )
        if csharp.returncode:
            raise RuntimeError(csharp.stdout + csharp.stderr)
        csharp_lines = csharp.stdout.splitlines()
        if len(csharp_lines) != len(batch):
            raise AssertionError(f"C# returned {len(csharp_lines)} of {len(batch)} blocks")
        for offset, (seed, line, csharp_hex) in enumerate(
            zip(batch, lines, csharp_lines, strict=True)
        ):
            modeled, python, csharp = lean_stages(line), python_stages(seed), csharp_stages(csharp_hex)
            if modeled != python or modeled != csharp:
                for index, (lean_stage, python_stage, csharp_stage) in enumerate(zip(modeled, python, csharp)):
                    if lean_stage != python_stage or lean_stage != csharp_stage:
                        raise AssertionError(f"Stage {STAGES[index]} differs at input {start + offset}")
                raise AssertionError(f"Source stage mismatch at input {start + offset}")
            for index in range(3, 12):
                changed = modeled[index][1] != modeled[index - 1][1]
                correction_outcomes[STAGES[index]][int(changed)] += 1
    print(f"Lean/Python/C# source parity: {len(seeds)} inputs x {len(STAGES)} stages matched")
    print("C5/B5 unchanged/changed transitions: " + ", ".join(
        f"{stage}={unchanged}/{changed}"
        for stage, (unchanged, changed) in correction_outcomes.items()
    ))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--random", type=int, default=128)
    parser.add_argument("--structured-bits", type=int, default=256)
    parser.add_argument("--batch-size", type=int, default=64)
    args = parser.parse_args()
    if args.random < 0 or not 0 <= args.structured_bits <= 512 or not 1 <= args.batch_size <= 128:
        parser.error("Invalid sample counts or batch size")
    run(args.random, args.structured_bits, args.batch_size)


if __name__ == "__main__":
    main()
