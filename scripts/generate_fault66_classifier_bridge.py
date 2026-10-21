"""Generate concrete Lean classifier receipts for certified Challenge 66 probes."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "docs/benchmarks/fault66-official-probes.json"
SECRET = 0xD3A5B79D
BITS = [(SECRET >> index) & 1 for index in reversed(range(31))]


def lean_bits(bits: list[int]) -> str:
    return "[" + ", ".join("true" if bit else "false" for bit in bits) + "]"


def render(start: int, through: int, namespace: str) -> tuple[str, str]:
    stages = json.loads(RECEIPT.read_text(encoding="utf-8"))["stages"]
    lines = [
        "import Fault66Classifier",
        "import ConcreteFault66Inference",
        *(f"import ConcreteFault66FullRunStage{index:02d}"
          for index in range(start, through + 1)),
        "",
        "/-! Kernel-checked source classifier outcomes for accepted probes. -/",
        f"namespace {namespace}",
        "open Cryptopals.ConcreteFault66CurveProbe",
        "open Cryptopals.ConcreteFault66Inference",
        "open Cryptopals.FaultOracle",
        "",
    ]
    module_name = namespace.split(".")[-1]
    audit = [f"import {module_name}", ""]
    for index in range(start, through + 1):
        tag = f"stage{index:02d}"
        module = f"Cryptopals.ConcreteFault66FullRunStage{index:02d}"
        target = stages[index]["targeted"]
        known = lean_bits(BITS[:index])
        suffix = lean_bits(BITS[index:])
        coefficient = 1
        for bit in BITS[:index]:
            coefficient = 2 * coefficient + bit
        direction = "zero" if target == 0 else "one"
        lean_target = "false" if target == 0 else "true"
        lines.extend([
            f"theorem {tag}_classified :",
            f"    classify fault {tag}_point {known} = some {lean_target} := by",
            f"  have hcoeff : coefficient 1 {known} = {coefficient} := by decide",
            f"  have hstate : afterPrefix {tag}_point {tag}_point {known} =",
            f"      {tag}_accumulator := by",
            "    calc",
            f"      afterPrefix {tag}_point {tag}_point {known} =",
            f"          coefficient 1 {known} • {tag}_point := by",
            f"        simpa only [one_nsmul] using afterPrefix_nsmul {tag}_point 1 {known}",
            f"      _ = {coefficient} • {tag}_point := by rw [hcoeff]",
            f"      _ = {tag}_accumulator := {tag}_scalar",
            f"  have hsplit : {module}.bits = {known} ++ {suffix} := by decide",
            f"  have hprefix : oracle fault {tag}_point {tag}_point {known} = true := by",
            f"    have hfull := {module}.oracle_clear",
            "    rw [hsplit] at hfull",
            f"    exact oracle_prefix_clear fault {tag}_point {known} {suffix} hfull",
            f"  have hpattern : fault {tag}_accumulator {tag}_accumulator = false ∧",
            f"      fault {tag}_doubled {tag}_point = false ∧",
            f"      fault {tag}_doubled {tag}_doubled = {'true' if target == 0 else 'false'} ∧",
            f"      fault {tag}_added {tag}_added = {'true' if target == 1 else 'false'} := by",
            f"    simpa only [fault] using {tag}_probe_faults",
            f"  exact classify_{direction}_from_point_receipt fault",
            f"    {tag}_point {tag}_accumulator {tag}_doubled {tag}_added",
            f"    {known} hprefix hstate {tag}_double {tag}_add hpattern",
            "",
        ])
        audit.append(
            f"#print axioms {namespace}.{tag}_classified"
        )
    lines += [f"end {namespace}", ""]
    audit.append("")
    return "\n".join(lines), "\n".join(audit)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=int, choices=range(30), required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    name = f"ConcreteFault66ClassifierStage{args.stage:02d}"
    namespace = f"Cryptopals.{name}"
    target = ROOT / "lean" / f"{name}.lean"
    audit_target = ROOT / "lean" / f"AuditSet8{name}.lean"
    source, audit = render(args.stage, args.stage, namespace)
    if args.check:
        if target.read_text(encoding="utf-8") != source:
            raise SystemExit("stale concrete classifier bridge")
        if audit_target.read_text(encoding="utf-8") != audit:
            raise SystemExit("stale concrete classifier audit")
        print(f"classifier stage {args.stage:02d} is current")
    else:
        target.write_text(source, encoding="utf-8")
        audit_target.write_text(audit, encoding="utf-8")
        print(f"classifier stage {args.stage:02d} generated")


if __name__ == "__main__":
    main()
