"""Generate isolated Lean checks for the first Psi-11 Jacobian doubling.

Each intermediate from the manual Python quotient ring is treated as an
untrusted proposal and checked against one source-shaped operation.
"""

from __future__ import annotations

import argparse
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
J = "Cryptopals.SchoofPsi11JacobianSource"
D = "Cryptopals.SchoofPsi11SourceData"
OPS = (
    ("FirstXX", f"{J}.pairMul {J}.first.x {J}.first.x"),
    ("FirstYY", f"{J}.pairMul {J}.first.y {J}.first.y"),
    ("FirstYYYY", f"{J}.pairMul {D}.firstYY {D}.firstYY"),
    ("FirstS", f"{J}.pairScale 4 ({J}.pairMul {J}.first.x {D}.firstYY)"),
    ("FirstZ2", f"{J}.pairMul {J}.first.z {J}.first.z"),
    ("FirstM", f"{J}.pairAdd ({J}.pairScale 3 {D}.firstXX) "
     f"({J}.pairMul {J}.curveA ({J}.pairMul {D}.firstZ2 {D}.firstZ2))"),
    ("FirstMM", f"{J}.pairMul {D}.firstM {D}.firstM"),
    ("FirstTwoS", f"{J}.pairScale 2 {D}.firstS"),
    ("FirstDoubleX", f"{J}.pairSub {D}.firstMM {D}.firstTwoS"),
    ("FirstSX3", f"{J}.pairSub {D}.firstS {D}.firstDoubleX"),
    ("FirstMX", f"{J}.pairMul {D}.firstM {D}.firstSX3"),
    ("FirstEightYYYY", f"{J}.pairScale 8 {D}.firstYYYY"),
    ("FirstDoubleY", f"{J}.pairSub {D}.firstMX {D}.firstEightYYYY"),
    ("FirstDoubleZ", f"{J}.pairScale 2 ({J}.pairMul {J}.first.y {J}.first.z)"),
)


def operations(kind: str) -> tuple[tuple[str, str], ...]:
    if kind == "First":
        return OPS
    return tuple(
        (name.replace("First", "Two"),
         expression.replace(f"{J}.first", f"{J}.two")
                   .replace(f"{D}.first", f"{D}.two"))
        for name, expression in OPS
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", nargs="?", choices=("First", "Two"),
                        default="First")
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    targets = []
    for name, expression in operations(args.kind):
        module = f"SchoofPsi11Source{name}"
        content = f"""import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.{module}
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    {expression} = {D}.{name[0].lower() + name[1:]} := by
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

    if not args.check_lean:
        lakefile = LEAN / "lakefile.toml"
        content = lakefile.read_text(encoding="utf-8")
        for module in targets:
            block = f'[[lean_lib]]\nname = "{module}"\n'
            if block not in content:
                content += "\n" + block
        lakefile.write_text(content, encoding="utf-8")
    print(f"Generated {len(targets)} {args.kind} doubling checks")


if __name__ == "__main__":
    main()
