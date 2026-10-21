"""Check kernel-certified windows of the seeded timing attacker's shuffles.

The first window starts at stream offset zero. The second starts after its
255 accepted draws, conditional on the source's shuffle schedule. The final
window's starting offset remains conditional on the intervening schedule.
"""

import argparse
import hashlib
import sys
from dataclasses import dataclass

from _common import ROOT

sys.path.insert(0, str(ROOT))
from Python.Set5.sha256_manual import digest as sha256_manual  # noqa: E402

DRAW_COUNT = 255
CHUNK_SIZE = 32
PREFIX = b"Cryptopals fixture\0Timing attacker"


@dataclass(frozen=True)
class Window:
    name: str
    module: str
    dependency: str
    start_block: int
    block_count: int
    base: int
    selected_index: int
    selected_value: int
    numeric_rewrites: tuple[str, ...]
    extra_dependency: str | None = None

    @property
    def stream(self) -> str:
        if self.name in ("first", "second"):
            return f"{self.name}ShuffleStream"
        return (
            '(fixtureSegment (ascii "Timing attacker") '
            f"{self.start_block} {self.block_count})"
        )


WINDOWS = (
    Window(
        "first",
        "Timing32FirstShuffle",
        "Timing32AttackerBlocks000002",
        0,
        34,
        0,
        0,
        25,
        (
            "unfold firstShuffleStream",
            "rw [timing_attacker_counter_zero, timing_attacker_counter_one,",
            "  attacker_segment_2_32]",
        ),
    ),
    Window(
        "second",
        "Timing32SecondShuffle",
        "Timing32AttackerBlocks000034",
        31,
        35,
        28,
        0,
        70,
        (
            "unfold secondShuffleStream",
            "rw [attacker_block_31, attacker_block_32, attacker_block_33,",
            "  attacker_segment_34_32]",
        ),
        "Timing32AttackerBlocks000002",
    ),
    Window(
        "final",
        "Timing32FinalShuffle",
        "Timing32AttackerBlocks039365",
        39_365,
        33,
        20,
        25,
        174,
        (
            "rw [show 33 = 32 + 1 by decide, fixture_segment_succ,",
            "  attacker_segment_39365_32, timing_attacker_final_block]",
        ),
    ),
)


def values(window: Window) -> tuple[list[int], list[int], list[list[int]]]:
    blocks = []
    for counter in range(window.start_block, window.start_block + window.block_count):
        source = PREFIX + counter.to_bytes(8, "big")
        reference = hashlib.sha256(source).digest()
        assert reference == sha256_manual(source)
        blocks.append(reference)
    stream = b"".join(blocks)
    words = [
        int.from_bytes(
            stream[window.base + 4 * draw : window.base + 4 * draw + 4], "big"
        )
        for draw in range(DRAW_COUNT)
    ]
    assert len(stream) >= window.base + 4 * DRAW_COUNT
    assert all(word < 2**32 - 2**32 % (256 - draw) for draw, word in enumerate(words))
    order = list(range(256))
    states = [order.copy()]
    for draw, word in enumerate(words):
        index = 255 - draw
        other = word % (index + 1)
        order[index], order[other] = order[other], order[index]
        if (draw + 1) % CHUNK_SIZE == 0 or draw + 1 == DRAW_COUNT:
            states.append(order.copy())
    assert order[window.selected_index] == window.selected_value
    return words, order, states


def lean_list(values: list[int], width: int) -> str:
    return (
        "["
        + ",\n       ".join(
            ", ".join(str(value) for value in values[index : index + width])
            for index in range(0, len(values), width)
        )
        + "]"
    )


def render(window: Window) -> tuple[str, str]:
    words, order, states = values(window)
    name = window.name
    word_def = f"{name}ShuffleWords"
    source = [
        f"import {window.dependency}",
        *([f"import {window.extra_dependency}"] if window.extra_dependency else []),
        "",
        f"/-! Kernel-checked {name} 256-candidate Fisher–Yates window. -/",
        "namespace Cryptopals.NoisyTiming",
        "open Cryptopals.FixedXor Cryptopals.SingleByteXor",
        "set_option maxRecDepth 100000",
        "set_option maxHeartbeats 0",
        "",
    ]
    audit = [f"import {window.module}", ""]
    if name == "first":
        source.extend(
            [
                "private def firstShuffleStream : List Byte :=",
                '  fixtureHashBlock (ascii "Timing attacker") 0 ++',
                '    fixtureHashBlock (ascii "Timing attacker") 1 ++',
                '    fixtureSegment (ascii "Timing attacker") 2 32',
                "",
                "theorem first_shuffle_stream_source : firstShuffleStream =",
                '    fixtureStream (ascii "Timing attacker") 34 := by',
                "  rw [show 34 = 2 + 32 by decide, fixture_stream_add]",
                "  rfl",
                "",
            ]
        )
        audit.append("#print axioms Cryptopals.NoisyTiming.first_shuffle_stream_source")
    elif name == "second":
        source.extend(
            [
                "private def secondShuffleStream : List Byte :=",
                '  fixtureHashBlock (ascii "Timing attacker") 31 ++',
                '    fixtureHashBlock (ascii "Timing attacker") 32 ++',
                '    fixtureHashBlock (ascii "Timing attacker") 33 ++',
                '    fixtureSegment (ascii "Timing attacker") 34 32',
                "",
                "theorem second_shuffle_stream_source : secondShuffleStream =",
                '    fixtureSegment (ascii "Timing attacker") 31 35 := by',
                "  rw [show 35 = 3 + 32 by decide, fixture_segment_add]",
                "  rfl",
                "",
            ]
        )
        audit.append(
            "#print axioms Cryptopals.NoisyTiming.second_shuffle_stream_source"
        )
    source.extend([f"private def {word_def} : List Nat :=", "  List.flatten ["])
    chunks = [
        (start, min(CHUNK_SIZE, DRAW_COUNT - start))
        for start in range(0, DRAW_COUNT, CHUNK_SIZE)
    ]
    for start, count in chunks:
        comma = "," if start + count < DRAW_COUNT else ""
        source.append(
            f"    timingShuffleChunk {window.stream} {window.base} "
            f"{start} {count}{comma}"
        )
    source.extend(["  ]", ""])
    for start, count in chunks:
        label = f"{name}_shuffle_chunk_{start}"
        source.extend(
            [
                f"theorem {label} :",
                f"    timingShuffleChunk {window.stream} {window.base} "
                f"{start} {count} =",
                "      " + lean_list(words[start : start + count], 5) + " := by",
                "  unfold timingShuffleChunk timingShuffleWord",
                *["  " + line for line in window.numeric_rewrites],
                "  decide +kernel",
                "",
            ]
        )
        audit.append(f"#print axioms Cryptopals.NoisyTiming.{label}")
    for chunk_index, (start, count) in enumerate(chunks):
        label = f"{name}_shuffle_state_{start}"
        before = (
            "((List.range 256).toArray, 0)"
            if chunk_index == 0
            else f"({lean_list(states[chunk_index], 10)}.toArray, {start})"
        )
        after = f"({lean_list(states[chunk_index + 1], 10)}.toArray, {start + count})"
        source.extend(
            [
                f"theorem {label} :",
                f"    timingShuffleAdvance {before}",
                f"      (timingShuffleChunk {window.stream} {window.base} "
                f"{start} {count}) =",
                f"      {after} := by",
                f"  rw [{name}_shuffle_chunk_{start}]",
                "  decide +kernel",
                "",
            ]
        )
        audit.append(f"#print axioms Cryptopals.NoisyTiming.{label}")
    source.extend(
        [
            f"theorem {name}_shuffle_source_words : {word_def} =",
            "    (List.range 255).map (timingShuffleWord",
            f"      {window.stream} {window.base}) := by",
            "  rfl",
            "",
            f"theorem {name}_shuffle_words : {word_def} =",
            "      " + lean_list(words, 5) + " := by",
            f"  simp [{word_def}, "
            + ", ".join(f"{name}_shuffle_chunk_{start}" for start, _ in chunks)
            + "]",
            "",
            f"theorem {name}_shuffle_all_draws_accepted :",
            f"    timingShuffleAccepts {word_def} = true := by",
            f"  rw [{name}_shuffle_words]",
            "  decide +kernel",
            "",
            f"theorem {name}_shuffle_sampler_draw (draw : Nat) (hd : draw < 255) :",
            f"    fixtureBelow {window.stream}",
            f"      ({window.base} + 4 * draw) (256 - draw) 256 =",
            f"      some ({word_def}[draw]! % (256 - draw),",
            f"        {window.base} + 4 * (draw + 1)) := by",
            f"  apply timing_shuffle_below_at {window.stream}",
            f"    {window.base} draw 255 {word_def} hd",
            f"    {name}_shuffle_all_draws_accepted",
            f"  rw [{name}_shuffle_source_words]",
            "  simp [hd]",
            "",
            f"theorem {name}_shuffle_offset_run :",
            f"    timingShuffleOffsetRun {window.stream}",
            f"      {window.base} 0 255 = some ({window.base} + 1020) := by",
            f"  apply timing_shuffle_full_run {window.stream}",
            f"    {window.base} {word_def} {name}_shuffle_all_draws_accepted",
            "  intro draw hd",
            f"  rw [{name}_shuffle_source_words]",
            "  simp [hd]",
            "",
            f"theorem {name}_shuffle_order :",
            f"    (timingShuffleOrder {word_def}).toList =",
            "      " + lean_list(order, 10) + " := by",
            f"  unfold timingShuffleOrder {word_def}",
            "  rw [timing_shuffle_advance_flatten]",
            "  simp only [List.foldl_cons, List.foldl_nil]",
            "  rw ["
            + ", ".join(f"{name}_shuffle_state_{start}" for start, _ in chunks)
            + "]",
            "",
            f"theorem {name}_shuffle_selected :",
            f"    (timingShuffleOrder {word_def})[{window.selected_index}]! =",
            f"      {window.selected_value} := by",
            f"  rw [{name}_shuffle_words]",
            "  decide +kernel",
            "",
        ]
    )
    for label in (
        f"{name}_shuffle_source_words",
        f"{name}_shuffle_words",
        f"{name}_shuffle_all_draws_accepted",
        f"{name}_shuffle_sampler_draw",
        f"{name}_shuffle_offset_run",
        f"{name}_shuffle_order",
        f"{name}_shuffle_selected",
    ):
        audit.append(f"#print axioms Cryptopals.NoisyTiming.{label}")
    global_base = 32 * window.start_block + window.base
    full_blocks = window.start_block + window.block_count
    if name == "first":
        source.extend(
            [
                "theorem first_shuffle_full_stream_run :",
                "    timingShuffleOffsetRun (fixtureStream "
                '(ascii "Timing attacker") 34)',
                "      0 0 255 = some 1020 := by",
                "  simpa [first_shuffle_stream_source] using first_shuffle_offset_run",
                "",
                "theorem first_shuffle_long_stream_run :",
                "    timingShuffleOffsetRun (fixtureStream "
                '(ascii "Timing attacker") 66)',
                "      0 0 255 = some 1020 := by",
                "  have hw : ∀ draw < 255, firstShuffleWords[draw]! =",
                '      timingShuffleWord (fixtureStream (ascii "Timing attacker") 66)',
                "        0 draw := by",
                "    intro draw hd",
                "    rw [first_shuffle_source_words, first_shuffle_stream_source]",
                "    simpa [hd] using (timing_shuffle_word_stream_extension",
                '      (ascii "Timing attacker") 34 32 0 draw (by omega)).symm',
                "  exact timing_shuffle_full_run _ _ firstShuffleWords",
                "    first_shuffle_all_draws_accepted hw",
                "",
            ]
        )
    else:
        source.extend(
            [
                f"theorem {name}_shuffle_full_stream_run :",
                '    timingShuffleOffsetRun (fixtureStream (ascii "Timing attacker")',
                f"      {full_blocks}) {global_base} 0 255 =",
                f"      some ({global_base} + 1020) := by",
                f"  have hw : ∀ draw < 255, {word_def}[draw]! =",
                '      timingShuffleWord (fixtureSegment (ascii "Timing attacker")',
                f"        {window.start_block} {window.block_count}) "
                f"{window.base} draw := by",
                "    intro draw hd",
                f"    rw [{name}_shuffle_source_words"
                + (", second_shuffle_stream_source]" if name == "second" else "]"),
                "    simp [hd]",
                "  simpa using timing_shuffle_full_run_segment",
                f'    (ascii "Timing attacker") {window.start_block}',
                f"    {window.block_count} {window.base} {word_def}",
                f"    (by decide) {name}_shuffle_all_draws_accepted hw",
                "",
            ]
        )
    audit.append(f"#print axioms Cryptopals.NoisyTiming.{name}_shuffle_full_stream_run")
    if name == "first":
        audit.append(
            "#print axioms Cryptopals.NoisyTiming.first_shuffle_long_stream_run"
        )
    if name == "final":
        source.extend(
            [
                "theorem final_shuffle_control_at_26 :",
                "    (timingShuffleOrder finalShuffleWords)[25]! ^^^ 128 = 46 := by",
                "  rw [final_shuffle_selected]",
                "  decide",
                "",
            ]
        )
        audit.append("#print axioms Cryptopals.NoisyTiming.final_shuffle_control_at_26")
    source.extend(["end Cryptopals.NoisyTiming", ""])
    return "\n".join(source), "\n".join(audit) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate certificates")
    options = parser.parse_args()
    for window in WINDOWS:
        source, audit = render(window)
        for path, expected in (
            (ROOT / "lean" / f"{window.module}.lean", source),
            (ROOT / "lean" / f"Audit{window.module}.lean", audit),
        ):
            if options.write:
                path.write_text(expected, encoding="utf-8")
            elif not path.is_file() or path.read_text(encoding="utf-8") != expected:
                raise AssertionError(f"Stale or absent shuffle certificate: {path}")
    print("Timing 32: first, second and final shuffles match both SHA-256 routes")


if __name__ == "__main__":
    main()
