"""Explore whether a fixed pair of Naito free bits controls both tail signs.

The result is diagnostic evidence, not a proof of a search bound.
"""

import argparse
import random
import sys
from itertools import combinations
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from Python.Set7.md4_collision import MD4  # noqa: E402
from Python.Set7.md4_first_round_repair import naito_incremental_b3_candidate  # noqa: E402
from Python.Set7.md4_path_conditions import path_steps  # noqa: E402

FREE_INPUT_BITS = (4, 5, 11, 13, 14, 15, 16, 17, 18, 19,
                   20, 21, 22, 23, 24, 25, 26, 27, 30)
OUTPUT_MASKS = tuple(1 << ((19 + bit) % 32) for bit in FREE_INPUT_BITS)


def prepared_block(source: bytes) -> bytes:
    prepared = []

    def observe(stage: str, block: bytes) -> None:
        if stage == "after_c6":
            prepared.append(block)

    MD4.wangsAttack(source, True, True, stage_observer=observe)
    if len(prepared) != 1:
        raise AssertionError("Expected exactly one prepared block")
    return prepared[0]


def signs(block: bytes, mask: int) -> int:
    trial = naito_incremental_b3_candidate(block, mask) if mask else block
    steps = path_steps(trial)
    return ((steps[35] >> 31) & 1) * 2 + ((steps[36] >> 31) & 1)


def analyze(samples: int, seed: int) -> None:
    rng = random.Random(seed)
    pairs = tuple(combinations(range(19), 2))
    complete = {pair: 0 for pair in pairs}
    onebit_changes = [0] * 19
    for _ in range(samples):
        block = prepared_block(rng.randbytes(64))
        baseline = signs(block, 0)
        singles = [signs(block, mask) for mask in OUTPUT_MASKS]
        for position, outcome in enumerate(singles):
            onebit_changes[position] += outcome != baseline
        for left, right in pairs:
            outcomes = {baseline, singles[left], singles[right],
                        signs(block, OUTPUT_MASKS[left] | OUTPUT_MASKS[right])}
            complete[left, right] += len(outcomes) == 4
    leaders = sorted(complete.items(), key=lambda item: item[1], reverse=True)[:10]
    print(f"samples={samples} seed={seed:#x}")
    print("onebit_change_counts=" + ",".join(map(str, onebit_changes)))
    print("best_pair_coverage=" + ",".join(
        f"{left}:{right}:{count}" for (left, right), count in leaders
    ))
    print(f"universally_complete_pairs={sum(count == samples for count in complete.values())}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=256)
    parser.add_argument("--seed", type=lambda text: int(text, 0), default=0x55A55A)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    analyze(args.samples, args.seed)


if __name__ == "__main__":
    main()
