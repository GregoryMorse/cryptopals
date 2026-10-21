"""Reproducible diagnostic for Challenge 55's implemented retry premise.

This measures the actual modifier and final verifier. It is not a probability
proof and uses a deterministic PRNG only to make regressions reproducible.
"""

import argparse
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from Python.Set4.hashes import md4_digest_manual
from Python.Set7.md4_collision import MD4, apply_wang_differential_manual
from Python.Set7.md4_path_conditions import CONDITIONS, has_implemented_path, path_steps

FREE_INPUT_BITS = (4, 5, 11, 13, 14, 15, 16, 17, 18, 19,
                   20, 21, 22, 23, 24, 25, 26, 27, 30)
TAIL_CONDITIONS = 2
if CONDITIONS[-TAIL_CONDITIONS:] != (
    (35, 31, False, 49, 0),
    (36, 31, False, 49, 0),
):
    raise AssertionError("Challenge 55 tail conditions changed")


def first_non_tail_failure(block: bytes) -> int | None:
    steps = path_steps(block)
    for index, (left_step, left_bit, equal, right_step, right_bit) in enumerate(
        CONDITIONS[:-TAIL_CONDITIONS]
    ):
        right_word = (
            0 if right_step == 49 else
            0xEFCDAB89 if right_step == 48 else steps[right_step]
        )
        if (((steps[left_step] >> left_bit) & 1) ==
                ((right_word >> right_bit) & 1)) != equal:
            return index
    return None


def profile(samples: int, seed: int) -> tuple[Counter[str], Counter[int]]:
    rng = random.Random(seed)
    counts: Counter[str] = Counter()
    indices: Counter[int] = Counter()
    for _ in range(samples):
        prepared: list[bytes] = []
        after_c6: list[bytes] = []

        def observe(stage: str, block: bytes) -> None:
            if stage == "fallback":
                prepared.append(block)
            elif stage == "after_c6":
                after_c6.append(block)
        candidate = MD4.wangsAttack(
            rng.randbytes(64), True, True,
            stage_observer=observe,
        )
        if len(after_c6) != 1:
            raise AssertionError("Naito modifier skipped or repeated c6 stage")
        prepared_steps = path_steps(after_c6[0])
        b9_sign = (prepared_steps[35] >> 31) & 1
        a10_sign = (prepared_steps[36] >> 31) & 1
        counts[f"prepared_tail_{b9_sign}{a10_sign}"] += 1
        failed = first_non_tail_failure(after_c6[0])
        if failed is not None:
            counts["prepared_non_tail_failure"] += 1
            counts[f"prepared_failure_at_{failed}"] += 1
        if candidate is None:
            counts["no_candidate"] += 1
            continue
        counts["fallback" if prepared else "early"] += 1
        if prepared:
            if len(prepared) != 1:
                raise AssertionError("Naito modifier entered fallback more than once")
            changed = path_steps(prepared[0])[11] ^ path_steps(candidate)[11]
            index = sum(1 << position for position, bit in enumerate(FREE_INPUT_BITS)
                        if changed & (1 << ((19 + bit) % 32)))
            if changed != sum(1 << ((19 + bit) % 32)
                              for position, bit in enumerate(FREE_INPUT_BITS)
                              if index & (1 << position)):
                raise AssertionError("Naito fallback changed an unlisted free bit")
            indices[index] += 1
        else:
            indices[0] += 1
        if not has_implemented_path(candidate):
            counts["failed_path"] += 1
            continue
        counts["full_path"] += 1
        partner = apply_wang_differential_manual(candidate)
        if candidate != partner and md4_digest_manual(candidate) == md4_digest_manual(partner):
            counts["collision"] += 1
        else:
            counts["failed_digest"] += 1
    return counts, indices


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=1024)
    parser.add_argument("--seed", type=lambda value: int(value, 0), default=0x55A55A)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    counts, indices = profile(args.samples, args.seed)
    print(f"samples={args.samples} seed={args.seed:#x}")
    for name in ("collision", "failed_digest", "failed_path", "early", "fallback", "no_candidate"):
        print(f"{name}={counts[name]}")
    print(f"prepared_non_tail_failure={counts['prepared_non_tail_failure']}")
    print("prepared_tail_00_01_10_11=" + ",".join(
        str(counts[f"prepared_tail_{first}{second}"])
        for first, second in ((0, 0), (0, 1), (1, 0), (1, 1))
    ))
    if counts["prepared_non_tail_failure"]:
        print("first_failing_condition_counts=" + ",".join(
            f"{name.removeprefix('prepared_failure_at_')}:{count}"
            for name, count in sorted(counts.items())
            if name.startswith("prepared_failure_at_")
        ))
    print("empirical_success=" + str(counts["collision"] / args.samples))
    print("largest_selected_index=" + str(max(indices, default=0)))
    print("index_0_to_15=" + ",".join(str(indices[index]) for index in range(16)))


if __name__ == "__main__":
    main()
