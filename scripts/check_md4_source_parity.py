"""Compare the exact corrected-source prepared block in Lean, Python, C#.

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


def source_words(block: bytes) -> str:
    return ",".join(str(int.from_bytes(block[index:index + 4], "little"))
                    for index in range(0, 64, 4))


def python_prepared(block: bytes) -> bytes:
    prepared = []

    def observe(stage: str, value: bytes) -> None:
        if stage == "after_c6":
            prepared.append(value)

    MD4.wangsAttack(block, True, True, stage_observer=observe)
    if len(prepared) != 1:
        raise AssertionError("Python source did not produce one prepared block")
    return prepared[0]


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
    subprocess.run(["dotnet", "build", "--no-restore", "CSharp"],
                   cwd=ROOT, env=tool_environment(),
                   text=True, capture_output=True, check=True)
    for start in range(0, len(seeds), batch_size):
        batch = seeds[start:start + batch_size]
        result = subprocess.run(
            ["lake", "env", "lean", "-M", "2048", "--run", "MD4SourceInterop55.lean",
             *(source_words(seed) for seed in batch)],
            cwd=ROOT / "lean", env=tool_environment(),
            text=True, capture_output=True, check=True,
        )
        lines = result.stdout.splitlines()
        if len(lines) != len(batch):
            raise AssertionError(f"Lean returned {len(lines)} of {len(batch)} blocks")
        csharp = subprocess.run(
            ["dotnet", "run", "--no-build", "--no-restore", "--project", "CSharp",
             "--", "--md4-source-interop", *(seed.hex() for seed in batch)],
            cwd=ROOT, env=tool_environment(),
            text=True, capture_output=True, check=True,
        )
        csharp_lines = csharp.stdout.splitlines()
        if len(csharp_lines) != len(batch):
            raise AssertionError(f"C# returned {len(csharp_lines)} of {len(batch)} blocks")
        for offset, (seed, line, csharp_hex) in enumerate(
            zip(batch, lines, csharp_lines, strict=True)
        ):
            words = [int(item) for item in line.split(",")]
            if len(words) != 16 or any(not 0 <= word < 2**32 for word in words):
                raise AssertionError(f"Invalid Lean block at index {start + offset}")
            lean_bytes = b"".join(word.to_bytes(4, "little") for word in words)
            python_bytes = python_prepared(seed)
            csharp_bytes = bytes.fromhex(csharp_hex)
            if lean_bytes != python_bytes or lean_bytes != csharp_bytes:
                raise AssertionError(f"Prepared-block mismatch at index {start + offset}")
    print(f"Lean/Python/C# source parity: {len(seeds)} initial blocks matched exactly")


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
