"""Propose structural compositions of the independently checked LLL blocks."""

from __future__ import annotations

from _common import ROOT, entrypoint
from generate_lll_bounded_certificates import propose


def block(index: int) -> str:
    return f"ConcreteLll62TableBlock{index:03d}"


def receipt_bridges(receipt: dict, records: list[list]) -> None:
    offset = 0
    for group in range(10):
        selected = records[group * 1000 : (group + 1) * 1000]
        count = sum(
            sum(bool(multiple) for _, multiple in choices) + int(exchanged)
            for _, choices, exchanged in selected
        )
        finish = offset + count
        stages, fragments = [], []
        for stage in range(offset // 100, (finish - 1) // 100 + 1):
            name = f"ConcreteLll62TraceStage{stage:02d}"
            stages.append(name)
            lower = max(offset - stage * 100, 0)
            upper = min(finish - stage * 100, len(receipt["steps"]) - stage * 100, 100)
            term = name + ".steps"
            if lower:
                term = f"({term}.drop {lower})"
            if upper < min(100, len(receipt["steps"]) - stage * 100):
                term = f"({term}.take {upper - lower})"
            fragments.append(term)
        module = f"ConcreteLll62ReceiptBridge{group:02d}"
        owner = f"ConcreteLll62TableGroup{group:02d}"
        text = "\n".join(
            [
                f"import {owner}",
                *(f"import {name}" for name in stages),
                "",
                "set_option autoImplicit false",
                "set_option maxRecDepth 10000",
                "set_option maxHeartbeats 0",
                "",
                "/-! Bounded exact comparison with the existing "
                "row-operation receipt. -/",
                f"namespace Cryptopals.{module}",
                "",
                "def receipt : List LllRowReplay62.Step :=\n  "
                + " ++\n    ".join(fragments),
                "",
                f"theorem receipt_equal : {owner}.rawSteps = receipt := by",
                "  decide +kernel",
                "",
                f"end Cryptopals.{module}",
                "",
            ]
        )
        (ROOT / "lean" / f"{module}.lean").write_text(
            text, encoding="utf-8", newline="\n"
        )
        offset = finish
    assert offset == len(receipt["steps"])


def compose_final(boundaries: list[dict]) -> None:
    def group(index: int) -> str:
        return f"ConcreteLll62TableGroup{index:02d}"

    module = "ConcreteLll62NumericalCertificate"
    lines = [
        *(f"import ConcreteLll62ReceiptBridge{i:02d}" for i in range(10)),
        "import ConcreteLll62InitialCertificate",
        "import ConcreteLll62DecisionTrace",
        "import LllTableComposition62",
        "import LllRawReceiptComposition62",
        "",
        "set_option autoImplicit false",
        "set_option maxRecDepth 30000",
        "set_option maxHeartbeats 0",
        "",
        "/-! Complete published numerical certificate. Every round, zero",
        "decision, swap and endpoint is checked by the kernel. Structural",
        "composition lifts the result to the actual total source reducer. -/",
        f"namespace Cryptopals.{module}",
        "",
        "open LllTableSegments62",
        "",
    ]
    previous = group(0) + ".records"
    for index in range(1, 10):
        last, first = block(index * 10 - 1), block(index * 10)
        end = block(index * 10 + 9)
        center = boundaries[index * 10]["index"]
        finish = boundaries[min(index * 10 + 10, 100)]["index"]
        current = f"({previous} ++ {group(index)}.records)"
        proof = group(0) + ".valid" if index == 1 else f"joined{index - 1}"
        lines += [
            f"private theorem joined{index} :",
            f"    certificate {block(0)}.input 1 {current}",
            f"      {end}.output {finish} = true := by",
            f"  have boundary : {last}.output = {first}.input := rfl",
            f"  have next := {group(index)}.valid",
            "  rw [← boundary] at next",
            f"  exact certificate_append {block(0)}.input {last}.output",
            f"    {end}.output 1 {center} {finish}",
            f"    {previous} {group(index)}.records {proof} next",
            "",
        ]
        previous = current
    raw = group(0) + ".rawSteps"
    for index in range(1, 10):
        raw = f"({raw} ++ {group(index)}.rawSteps)"
    lines += [
        f"def records := {previous}",
        f"def rawSteps := {raw}",
        "",
        "theorem valid :",
        f"    certificate {block(0)}.input 1 records",
        f"      {block(99)}.output 22 = true := joined9",
        "",
        "theorem record_count : records.length = 9966 := by",
        "  simp only [records, List.length_append, "
        + ", ".join(group(i) + ".record_count" for i in range(10))
        + "]",
        "",
        "theorem operation_count : rawSteps.length = 15417 := by",
        "  simp only [rawSteps, List.length_append, "
        + ", ".join(group(i) + ".operation_count" for i in range(10))
        + "]",
        "",
        "theorem emitted_eq :",
        "    (LllTraceVerification62.instructions records).map "
        "LllTraceArrayBridge62.raw = rawSteps := by",
        "  simp only [records, rawSteps, LllTableComposition62.raw_append, "
        + ", ".join(group(i) + ".emitted_eq" for i in range(10))
        + "]",
        "",
        "theorem receipt_eq : rawSteps = ConcreteLll62TraceGroup15.allSteps := by",
        "  unfold rawSteps",
        "  rw ["
        + ", ".join(
            f"ConcreteLll62ReceiptBridge{i:02d}.receipt_equal" for i in range(10)
        )
        + "]",
        "  simp only ["
        + ", ".join(f"ConcreteLll62ReceiptBridge{i:02d}.receipt" for i in range(10))
        + ",",
        "    "
        + ", ".join(f"ConcreteLll62TraceGroup{i:02d}.allSteps" for i in range(16))
        + ",",
        "    List.append_assoc, LllRawReceiptComposition62.split_join]",
        "",
        "theorem source_accepts :",
        "    (LllTraceVerification62.check ConcreteLll62ReductionState.initial "
        "1 records).isSome = true :=",
        "  certified_full_source ConcreteLll62ReductionState.initial 1 records",
        f"    {block(0)}.input {block(99)}.output 22",
        "    ConcreteLll62InitialCertificate.source_initial valid (by decide)",
        "",
        "theorem source_iteration_count : "
        "ConcreteLll62Termination.output.iterations = 9966 := by",
        "  have counted := LllTableComposition62.accepted_iteration_count",
        "    ConcreteLll62ReductionState.initial "
        "ConcreteLll62Termination.output.state 1",
        "    ConcreteLll62Termination.output.iterations records",
        "    ConcreteLll62Termination.source_execution source_accepts",
        "  exact counted.trans record_count",
        "",
        "theorem matches_receipt : "
        "ConcreteLll62DecisionTrace.matchesReceipt records = true := by",
        "  exact Bool.and_eq_true_iff.mpr",
        "    ⟨source_accepts, decide_eq_true (emitted_eq.trans receipt_eq)⟩",
        "",
        "theorem source_output : ConcreteLll62Termination.output.state.basis =",
        "    LllArrayLattice62.vectors 22 22 ConcreteLll62TraceStage154.expected :=",
        "  ConcreteLll62DecisionTrace.matching_receipt_output records matches_receipt",
        "",
        "theorem source_row_one :",
        "    ConcreteLll62Termination.output.state.basis (1 : Fin 22) =",
        "      ConcreteLll62DirectionObstruction.target :=",
        "  ConcreteLll62DecisionTrace.matching_receipt_witness records matches_receipt",
        "",
        f"end Cryptopals.{module}",
        "",
    ]
    (ROOT / "lean" / f"{module}.lean").write_text(
        "\n".join(lines), encoding="utf-8", newline="\n"
    )


def main() -> None:
    receipt, boundaries, records = propose(100)
    for group in range(10):
        first, last = group * 10, group * 10 + 9
        module = f"ConcreteLll62TableGroup{group:02d}"
        start, end = boundaries[first], boundaries[last + 1]
        lines = [
            *(f"import {block(i)}" for i in range(first, last + 1)),
            "import LllTraceArrayBridge62",
            "",
            "set_option autoImplicit false",
            "set_option maxRecDepth 10000",
            "set_option maxHeartbeats 0",
            "",
            "/-! Structural composition of ten bounded, kernel-checked blocks.",
            "The explicit sparse list is only a proposal until emitted_eq passes. -/",
            f"namespace Cryptopals.{module}",
            "",
            "open LllTableSegments62",
            "",
        ]
        previous = f"{block(first)}.records"
        for index in range(first + 1, last + 1):
            initial, earlier, name = block(first), block(index - 1), block(index)
            cursor, finish = boundaries[index]["index"], boundaries[index + 1]["index"]
            proof = (
                initial + ".valid"
                if index == first + 1
                else f"joined{index - first - 1}"
            )
            current = f"({previous} ++ {block(index)}.records)"
            lines += [
                f"private theorem joined{index - first} :",
                f"    certificate {block(first)}.input {start['index']} {current}",
                f"      {name}.output {finish} = true := by",
                f"  have boundary : {earlier}.output = {name}.input := rfl",
                f"  have next := {block(index)}.valid",
                "  rw [← boundary] at next",
                f"  exact certificate_append {initial}.input {earlier}.output",
                f"    {name}.output {start['index']} {cursor}",
                f"    {finish} {previous} {name}.records",
                f"    {proof} next",
                "",
            ]
            previous = current
        lines += [
            f"def records := {previous}",
            "",
            "theorem valid :",
            f"    certificate {block(first)}.input {start['index']} records",
            f"      {block(last)}.output {end['index']} = true := joined9",
            "",
            "theorem record_count : records.length = "
            + str(end["offset"] - start["offset"])
            + " := by",
            "  simp only [records, List.length_append, "
            + ", ".join(block(i) + ".record_count" for i in range(first, last + 1))
            + "]",
            "",
        ]
        raw = []
        for row, choices, exchanged in records[start["offset"] : end["offset"]]:
            raw += [
                f".reduce {row} {column} ({multiple})"
                for column, multiple in choices
                if multiple
            ]
            if exchanged:
                raw.append(f".swap {row}")
        lines += [
            "def rawSteps : List LllRowReplay62.Step := [",
            "  " + ",\n  ".join(raw),
            "]",
            "",
            "theorem emitted_eq :",
            "    (LllTraceVerification62.instructions records).map "
            "LllTraceArrayBridge62.raw = rawSteps := by",
            "  decide +kernel",
            "",
            f"theorem operation_count : rawSteps.length = {len(raw)} := by",
            "  decide +kernel",
            "",
            f"end Cryptopals.{module}",
            "",
        ]
        path = ROOT / "lean" / f"{module}.lean"
        path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    receipt_bridges(receipt, records)
    compose_final(boundaries)
    print(
        "Generated ten proposed structural groups; their kernel checks remain required"
    )


if __name__ == "__main__":
    entrypoint(main)
