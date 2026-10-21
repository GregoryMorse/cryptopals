"""Propose the small-scalar Jacobian path on the published Ψ13 quotient.

The generated arrays are untrusted. Each source operation is checked by
Lean against the manual quotient implementation, coordinate by coordinate.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
from Python.Set8.schoof import _TorsionComponent  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi13Scalar"
NAMESPACE = f"Cryptopals.{PREFIX}Data"
J = "Cryptopals.SchoofPsi13JacobianSource"


def lean_list(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(map(str, values)) + "]"


def lean_pair(value: tuple[tuple[int, ...], tuple[int, ...]]) -> str:
    return f"⟨{lean_list(value[0])}, {lean_list(value[1])}⟩"


def lean_point(point: tuple) -> str:
    return "⟨" + ", ".join(lean_pair(value) for value in point) + "⟩"


def write(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    ring = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(13, -95051, 11279326, FIELD),
    )
    origin = (ring.x, ring.y, ring.one)
    two = ring.double(origin)
    three = ring.add_points(origin, two)
    four = ring.double(two)
    six = ring.double(three)
    seven = ring.add_points(three, four)
    values = {"two": two, "three": three, "four": four,
              "six": six, "seven": seven}
    operations = {
        "Two": f"{J}.sourceDouble {J}.curveA {J}.origin",
        "Three": f"{J}.sourceAddDistinct {NAMESPACE}.origin {NAMESPACE}.two",
        "Four": f"{J}.sourceDouble {J}.curveA {NAMESPACE}.two",
        "Six": f"{J}.sourceDouble {J}.curveA {NAMESPACE}.three",
        "Seven": f"{J}.sourceAddDistinct {NAMESPACE}.three {NAMESPACE}.four",
    }
    data = (
        "import SchoofPsi13JacobianSource\n\n"
        "/-! Untrusted small-scalar coordinates on the Ψ13 quotient. -/\n"
        f"namespace {NAMESPACE}\n\n"
        f"def origin : {J}.SourcePoint := {J}.origin\n\n"
        + "\n\n".join(
            f"def {name} : {J}.SourcePoint := {lean_point(point)}"
            for name, point in values.items()
        )
        + f"\n\nend {NAMESPACE}\n"
    )
    write(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    modules = [f"{PREFIX}Data"]
    for name, expression in operations.items():
        module = f"{PREFIX}{name}"
        value = name.lower()
        if name == "Seven":
            content = (
                "import SchoofPsi13ScalarSevenAddFinal\n\n"
                f"namespace Cryptopals.{module}\n\n"
                f"theorem checked : {expression} = {NAMESPACE}.{value} :=\n"
                "  Cryptopals.SchoofPsi13ScalarSevenAddFinal.checked\n\n"
                f"end Cryptopals.{module}\n"
            )
            write(LEAN / f"{module}.lean", content, args.check_lean)
            modules.append(module)
            continue
        content = (
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{module}\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"theorem checked : {expression} = {NAMESPACE}.{value} := by\n"
            "  apply Cryptopals.SchoofProjective.Point.ext <;>\n"
            "    apply Cryptopals.SchoofTorsionRing.Pair.ext <;>\n"
            "    decide +kernel\n\n"
            f"end Cryptopals.{module}\n"
        )
        write(LEAN / f"{module}.lean", content, args.check_lean)
        modules.append(module)
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for module in modules:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {module}")
            lake_content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print("Generated 5 proposed Psi-13 small-scalar operations")


if __name__ == "__main__":
    main()
