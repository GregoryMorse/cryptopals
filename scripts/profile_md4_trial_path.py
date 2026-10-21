"""Probe non-first Naito trials for path or MD4-digest counterexamples.

This deterministic regression diagnostic is not a probability estimate or a
proof that the implemented path implies a collision.
"""

import argparse
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from Python.Set4.hashes import md4_digest_manual
from Python.Set7.md4_collision import MD4, apply_wang_differential_manual
from Python.Set7.md4_first_round_repair import naito_masked_b3_candidate
from Python.Set7.md4_path_conditions import has_implemented_path, path_steps
from scripts.profile_md4_sampler import first_non_tail_failure


FREE_B3_MASK = 0x41827FFF


def profile(sources: int, masks_per_source: int, seed: int) -> dict[str, int]:
    rng = random.Random(seed)
    counts = {
        "trials": 0,
        "prefix_failures": 0,
        "tail_passes": 0,
        "path_failures": 0,
        "early_difference_failures": 0,
        "post_edit_state_failures": 0,
        "terminal_word_failures": 0,
        "digest_failures": 0,
    }
    for _ in range(sources):
        prepared: list[bytes] = []

        def observe(stage: str, block: bytes) -> None:
            if stage == "after_c6":
                prepared.append(block)

        MD4.wangsAttack(rng.randbytes(64), True, True, stage_observer=observe)
        if len(prepared) != 1:
            raise AssertionError("Naito source did not produce one prepared block")

        for _ in range(masks_per_source):
            mask = rng.getrandbits(32) & FREE_B3_MASK
            candidate = naito_masked_b3_candidate(prepared[0], mask)
            counts["trials"] += 1
            if first_non_tail_failure(candidate) is not None:
                counts["prefix_failures"] += 1
                raise AssertionError(f"124-condition failure at mask {mask:#010x}")
            steps = path_steps(candidate)
            if not ((steps[35] >> 31) & 1 and (steps[36] >> 31) & 1):
                continue
            counts["tail_passes"] += 1
            if not has_implemented_path(candidate):
                counts["path_failures"] += 1
                raise AssertionError(f"126-condition failure at mask {mask:#010x}")
            partner = apply_wang_differential_manual(candidate)
            partner_steps = path_steps(partner)
            if (partner_steps[0] != steps[0] or
                partner_steps[1] != ((steps[1] + 0x40) & 0xFFFFFFFF) or
                partner_steps[2] != ((steps[2] - 0x80 + 0x400) & 0xFFFFFFFF) or
                partner_steps[3] != ((steps[3] + 0x02000000) & 0xFFFFFFFF) or
                partner_steps[4] != steps[4] or
                partner_steps[5] != ((steps[5] + 0x00002000) & 0xFFFFFFFF) or
                partner_steps[6] != ((steps[6] - 0x00040000 + 0x00200000)
                                     & 0xFFFFFFFF) or
                partner_steps[7] != ((steps[7] + 0x00001000) & 0xFFFFFFFF) or
                partner_steps[8] != ((steps[8] + 0x00010000) & 0xFFFFFFFF) or
                partner_steps[9] != ((steps[9] + 0x00080000 + 0x00100000
                                     - 0x02000000) & 0xFFFFFFFF) or
                partner_steps[10] != ((steps[10] - 0x20000000) & 0xFFFFFFFF) or
                partner_steps[11] != ((steps[11] + 0x80000000) & 0xFFFFFFFF) or
                partner_steps[12] != ((steps[12] + 0x00400000 + 0x02000000)
                                      & 0xFFFFFFFF) or
                partner_steps[13] != ((steps[13] - 0x04000000 + 0x10000000)
                                      & 0xFFFFFFFF) or
                partner_steps[14] != steps[14] or
                partner_steps[15] != ((steps[15] + 0x00040000) & 0xFFFFFFFF) or
                partner_steps[16] != ((steps[16] + 0x72000000) & 0xFFFFFFFF) or
                partner_steps[17] != steps[17] or
                partner_steps[18] != steps[18] or
                partner_steps[19] != ((steps[19] + 0x60000000) & 0xFFFFFFFF) or
                partner_steps[20] != ((steps[20] + 0x90000000) & 0xFFFFFFFF) or
                partner_steps[21] != steps[21] or
                partner_steps[22] != steps[22] or
                partner_steps[23] != steps[23] or
                partner_steps[24:35] != steps[24:35]):
                counts["early_difference_failures"] += 1
                raise AssertionError(
                    f"Wang differential steps 0..34 disagree: mask={mask:#010x} "
                    f"candidate={candidate.hex()}"
                )
            if steps[37:41] != partner_steps[37:41]:
                counts["post_edit_state_failures"] += 1
                raise AssertionError(
                    f"post-differential MD4 state counterexample: mask={mask:#010x} "
                    f"candidate={candidate.hex()}"
                )
            if steps[44:48] != partner_steps[44:48]:
                counts["terminal_word_failures"] += 1
                raise AssertionError(
                    f"final MD4 word-trace counterexample: mask={mask:#010x} "
                    f"candidate={candidate.hex()}"
                )
            if md4_digest_manual(candidate) != md4_digest_manual(partner):
                counts["digest_failures"] += 1
                raise AssertionError(
                    f"digest counterexample: mask={mask:#010x} "
                    f"candidate={candidate.hex()}"
                )
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=int, default=8)
    parser.add_argument("--masks-per-source", type=int, default=2000)
    parser.add_argument("--seed", type=lambda value: int(value, 0), default=0x55126)
    args = parser.parse_args()
    if args.sources < 1 or args.masks_per_source < 1:
        parser.error("sources and masks-per-source must be positive")
    print(profile(args.sources, args.masks_per_source, args.seed))


if __name__ == "__main__":
    main()
