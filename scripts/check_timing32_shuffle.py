"""Check the kernel-certified final seeded timing shuffle window.

This covers the final 255 attacker draws conditional on their starting offset;
the preceding sampler schedule is a separate, open proof obligation.
"""

import argparse
import hashlib
import sys

from _common import ROOT

sys.path.insert(0, str(ROOT))
from Python.Set5.sha256_manual import digest as sha256_manual  # noqa: E402

SOURCE = ROOT / "lean/Timing32FinalShuffle.lean"
AUDIT = ROOT / "lean/AuditTiming32FinalShuffle.lean"
START_BLOCK = 39_365
COUNT_BLOCKS = 33
DRAW_COUNT = 255
CHUNK_SIZE = 32


def certificate() -> tuple[str, str]:
    prefix = b"Cryptopals fixture\0Timing attacker"
    blocks = []
    for counter in range(START_BLOCK, START_BLOCK + COUNT_BLOCKS):
        value = prefix + counter.to_bytes(8, "big")
        reference = hashlib.sha256(value).digest()
        assert reference == sha256_manual(value)
        blocks.append(reference)
    stream = b"".join(blocks)
    words = [
        int.from_bytes(stream[20 + 4 * draw : 24 + 4 * draw], "big")
        for draw in range(DRAW_COUNT)
    ]
    assert all(word < 2**32 - 2**32 % (256 - draw) for draw, word in enumerate(words))
    order = list(range(256))
    for draw, word in enumerate(words):
        index = 255 - draw
        other = word % (index + 1)
        order[index], order[other] = order[other], order[index]
    assert order[25] == 174 and order[25] ^ 128 == 46

    source = [
        "import Timing32AttackerBlocks039365",
        "",
        "/-! The final 256-candidate shuffle starts 20 bytes into SHA-256 block",
        "39,365. Its starting offset depends on the earlier sampler schedule,",
        "which remains a separate source-refinement obligation. -/",
        "namespace Cryptopals.NoisyTiming",
        "open Cryptopals.FixedXor Cryptopals.SingleByteXor",
        "set_option maxRecDepth 100000",
        "set_option maxHeartbeats 0",
        "",
        "private def finalShuffleWord (stream : List Byte) (draw : Nat) : Nat :=",
        "  fixtureWord32 (fixtureRead stream (20 + 4 * draw) 4)",
        "",
        "private def finalShuffleChunk (stream : List Byte) "
        "(start count : Nat) : List Nat :=",
        "  (List.range count).map fun step => finalShuffleWord stream (start + step)",
        "",
        "private def finalShuffleWords : List Nat :=",
        "  List.flatten [",
    ]
    chunks = [
        (start, min(CHUNK_SIZE, DRAW_COUNT - start))
        for start in range(0, DRAW_COUNT, CHUNK_SIZE)
    ]
    for start, count in chunks:
        source.append(
            '    finalShuffleChunk (fixtureSegment (ascii "Timing attacker") '
            f"{START_BLOCK} {COUNT_BLOCKS}) {start} {count}"
            + ("," if start + count < DRAW_COUNT else "")
        )
    source.extend(
        [
            "  ]",
            "",
            "private def finalShuffleAccepts (draws : List Nat) : Bool :=",
            "  (List.range 255).all fun draw =>",
            "    draws[draw]! < 2 ^ 32 - 2 ^ 32 % (256 - draw)",
            "",
            "private def finalShuffleOrder (draws : List Nat) : Array Nat :=",
            "  (draws.foldl (fun (state : Array Nat × Nat) word =>",
            "    let (order, draw) := state",
            "    let index := 255 - draw",
            "    let other := word % (index + 1)",
            "    let left := order[index]!",
            "    let right := order[other]!",
            "    ((order.set! index right).set! other left, draw + 1))",
            "    ((List.range 256).toArray, 0)).1",
            "",
        ]
    )
    audit = ["import Timing32FinalShuffle", ""]
    for start, count in chunks:
        label = f"final_shuffle_chunk_{start}"
        values = words[start : start + count]
        source.extend(
            [
                f"theorem {label} :",
                '    finalShuffleChunk (fixtureSegment (ascii "Timing attacker") '
                f"{START_BLOCK} {COUNT_BLOCKS}) {start} {count} =",
                "      ["
                + ",\n       ".join(
                    ", ".join(str(value) for value in values[index : index + 5])
                    for index in range(0, len(values), 5)
                )
                + "] := by",
                "  unfold finalShuffleChunk finalShuffleWord",
                "  rw [show 33 = 32 + 1 by decide, fixture_segment_succ,",
                "    attacker_segment_39365_32, timing_attacker_final_block]",
                "  decide +kernel",
                "",
            ]
        )
        audit.append(f"#print axioms Cryptopals.NoisyTiming.{label}")
    source.extend(
        [
            "theorem final_shuffle_source_words : finalShuffleWords =",
            "    (List.range 255).map (finalShuffleWord",
            '      (fixtureSegment (ascii "Timing attacker") 39365 33)) := by',
            "  rfl",
            "",
            "theorem final_shuffle_words : finalShuffleWords =",
            "    ["
            + ",\n     ".join(
                ", ".join(str(value) for value in words[index : index + 5])
                for index in range(0, len(words), 5)
            )
            + "] := by",
            "  simp [finalShuffleWords, "
            + ", ".join(f"final_shuffle_chunk_{start}" for start, _ in chunks)
            + "]",
            "",
            "theorem final_shuffle_all_draws_accepted :",
            "    finalShuffleAccepts finalShuffleWords = true := by",
            "  rw [final_shuffle_words]",
            "  decide +kernel",
            "",
            "theorem final_shuffle_control_at_26 :",
            "    (finalShuffleOrder finalShuffleWords)[25]! ^^^ 128 = 46 := by",
            "  rw [final_shuffle_words]",
            "  decide +kernel",
            "",
            "end Cryptopals.NoisyTiming",
            "",
        ]
    )
    for label in (
        "final_shuffle_source_words",
        "final_shuffle_words",
        "final_shuffle_all_draws_accepted",
        "final_shuffle_control_at_26",
    ):
        audit.append(f"#print axioms Cryptopals.NoisyTiming.{label}")
    return "\n".join(source), "\n".join(audit) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write", action="store_true", help="regenerate the certificate"
    )
    options = parser.parse_args()
    source, audit = certificate()
    for path, expected in ((SOURCE, source), (AUDIT, audit)):
        if options.write:
            path.write_text(expected, encoding="utf-8")
        elif not path.is_file() or path.read_text(encoding="utf-8") != expected:
            raise AssertionError(f"Stale or absent final shuffle certificate: {path}")
    print("Timing 32: final shuffle window matches both SHA-256 routes")


if __name__ == "__main__":
    main()
