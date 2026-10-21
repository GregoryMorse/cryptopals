"""Generate isolated Psi-11 Jacobian addition certificate modules."""

from __future__ import annotations

import argparse
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
J = "Cryptopals.SchoofPsi11JacobianSource"
D = "Cryptopals.SchoofPsi11SourceData"


def data_module(kind: str) -> str:
    return ("SchoofPsi11SourceData" if kind == "Candidate"
            else f"SchoofPsi11Source{kind}Data")


def operations(kind: str, left: str, right: str) -> tuple[tuple[str, str], ...]:
    D = f"Cryptopals.{data_module(kind)}"
    L, R = f"{J}.{left}", f"{J}.{right}"
    def d(name: str) -> str:
        return f"{D}.{kind[0].lower() + kind[1:]}{name}"
    return (
        ("Z1Sq", f"{J}.pairMul {L}.z {L}.z"),
        ("Z2Sq", f"{J}.pairMul {R}.z {R}.z"),
        ("Z1Cube", f"{J}.pairMul {L}.z {d('Z1Sq')}"),
        ("Z2Cube", f"{J}.pairMul {R}.z {d('Z2Sq')}"),
        ("U1", f"{J}.pairMul {L}.x {d('Z2Sq')}"),
        ("U2", f"{J}.pairMul {R}.x {d('Z1Sq')}"),
        ("S1", f"{J}.pairMul {L}.y {d('Z2Cube')}"),
        ("S2", f"{J}.pairMul {R}.y {d('Z1Cube')}"),
        ("H", f"{J}.pairSub {d('U2')} {d('U1')}"),
        ("R", f"{J}.pairSub {d('S2')} {d('S1')}"),
        ("H2", f"{J}.pairMul {d('H')} {d('H')}"),
        ("H3", f"{J}.pairMul {d('H')} {d('H2')}"),
        ("U1H2", f"{J}.pairMul {d('U1')} {d('H2')}"),
        ("RR", f"{J}.pairMul {d('R')} {d('R')}"),
        ("RRMinusH3", f"{J}.pairSub {d('RR')} {d('H3')}"),
        ("TwoU1H2", f"{J}.pairScale 2 {d('U1H2')}"),
        ("X3", f"{J}.pairSub {d('RRMinusH3')} {d('TwoU1H2')}"),
        ("U1H2MinusX3", f"{J}.pairSub {d('U1H2')} {d('X3')}"),
        ("RTimes", f"{J}.pairMul {d('R')} {d('U1H2MinusX3')}"),
        ("S1H3", f"{J}.pairMul {d('S1')} {d('H3')}"),
        ("Y3", f"{J}.pairSub {d('RTimes')} {d('S1H3')}"),
        ("HZ1", f"{J}.pairMul {d('H')} {L}.z"),
        ("Z3", f"{J}.pairMul {d('HZ1')} {R}.z"),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("Candidate", "Three", "Seven", "Target"))
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    left, right = {
        "Candidate": ("first", "firstDoubled"),
        "Three": ("origin", "two"),
        "Seven": ("three", "four"),
        "Target": ("second", "seven"),
    }[args.kind]
    data_name = data_module(args.kind)
    D = f"Cryptopals.{data_name}"
    targets = []
    for suffix, expression in operations(args.kind, left, right):
        module = f"SchoofPsi11Source{args.kind}{suffix}"
        item_name = args.kind[0].lower() + args.kind[1:] + suffix
        content = f"""import SchoofPsi11JacobianSource
import {data_name}

namespace Cryptopals.{module}
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    {expression} = {D}.{item_name} := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.{module}
"""
        output = LEAN / f"{module}.lean"
        if args.check_lean:
            if output.read_text(encoding="utf-8") != content:
                raise SystemExit(f"Generated Lean source differs: {output}")
        elif not output.exists() or output.read_text(encoding="utf-8") != content:
            output.write_text(content, encoding="utf-8")
        targets.append(module)
    imports = "\n".join(f"import {module}" for module in targets)
    rewrites = ",\n    ".join(
        f"Cryptopals.SchoofPsi11Source{args.kind}{suffix}.checked"
        for suffix, _ in operations(args.kind, left, right)
    )
    data_prefix = args.kind[0].lower() + args.kind[1:]
    aggregate_name = f"SchoofPsi11Source{args.kind}Add"
    aggregate = f"""{imports}

namespace Cryptopals.{aggregate_name}

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.{data_name}

theorem source_add_checked :
    sourceAddDistinct {left} {right} =
      ⟨{data_prefix}X3, {data_prefix}Y3, {data_prefix}Z3⟩ := by
  simp only [sourceAddDistinct, Id.run]
  rw [{rewrites}]
  rfl

theorem matches_scan :
    sourceAddDistinct {left} {right} = {data_prefix} := by
  rw [source_add_checked]
  rfl

end Cryptopals.{aggregate_name}
"""
    aggregate_path = LEAN / f"{aggregate_name}.lean"
    if args.check_lean:
        if aggregate_path.read_text(encoding="utf-8") != aggregate:
            raise SystemExit(f"Generated Lean source differs: {aggregate_path}")
    elif (not aggregate_path.exists() or
          aggregate_path.read_text(encoding="utf-8") != aggregate):
        aggregate_path.write_text(aggregate, encoding="utf-8")
    targets.append(aggregate_name)
    if not args.check_lean:
        lakefile = LEAN / "lakefile.toml"
        source = lakefile.read_text(encoding="utf-8")
        for module in targets:
            block = f'[[lean_lib]]\nname = "{module}"\n'
            if block not in source:
                source += "\n" + block
        lakefile.write_text(source, encoding="utf-8")
    print(f"Generated {len(targets) - 1} {args.kind} addition checks and aggregate")


if __name__ == "__main__":
    main()
