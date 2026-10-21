"""Generate independently Lean-checked steps for the classical Psi-13 recurrence.

The Python arrays are proposals only. Lean checks every multiplication and
subtraction, then a separate theorem interprets them as division polynomials.
"""

from __future__ import annotations

import argparse
import ast
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from Python.Set8.division_polynomials import add, multiply, negate  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933


def array(file: str, name: str) -> tuple[int, ...]:
    content = (LEAN / file).read_text(encoding="utf-8")
    match = re.search(rf"\bdef {re.escape(name)}\s*:\s*List [^:=]+:=\s*(\[[^]]*\])", content)
    if match is None:
        raise ValueError(f"missing {file}:{name}")
    return tuple(ast.literal_eval(match.group(1)))


def difference(left: tuple[int, ...], right: tuple[int, ...]) -> tuple[int, ...]:
    return add(left, negate(right, FIELD), FIELD)


def put(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    p7 = "SchoofPsi7PublishedRecurrenceData.lean"
    p11 = "SchoofPsi11ElevenData.lean"
    psi3_square = array(p7, "psi3Square")
    psi4 = array(p7, "psi4")
    psi5 = array(p7, "psi5")
    psi5_square = array(p11, "psi5Square")
    psi6 = array("SchoofPsi11SixData.lean", "coefficients")
    psi6_cube = array(p11, "psi6Cube")
    psi7 = array("SchoofPsi7PublishedData.lean", "coefficients")
    psi2_square = array(p7, "psi2Square")

    operations: list[tuple[str, str, str, str, tuple[int, ...]]] = []
    def mul(name: str, left_name: str, right_name: str,
            left: tuple[int, ...], right: tuple[int, ...]) -> tuple[int, ...]:
        value = multiply(left, right, FIELD)
        operations.append((name, "multiplyIntegerLoops", left_name, right_name, value))
        return value

    def sub(name: str, left_name: str, right_name: str,
            left: tuple[int, ...], right: tuple[int, ...]) -> tuple[int, ...]:
        value = difference(left, right)
        operations.append((name, "sourceIntegerDifference", left_name, right_name, value))
        return value

    eight_left = mul("eightLeft", "psi3Square", "psi6",
                     psi3_square, psi6)
    eight_inner = sub("eightInner", "eightLeft", "psi5Square",
                      eight_left, psi5_square)
    psi8 = mul("psi8", "psi4", "eightInner", psi4, eight_inner)
    thirteen_inner = mul("thirteenInner", "psi6Cube", "psi2Square",
                         psi6_cube, psi2_square)
    thirteen_left = mul("thirteenLeft", "psi8", "thirteenInner",
                        psi8, thirteen_inner)
    psi7_square = mul("psi7Square", "psi7", "psi7", psi7, psi7)
    psi7_cube = mul("psi7Cube", "psi7Square", "psi7",
                    psi7_square, psi7)
    thirteen_right = mul("thirteenRight", "psi5", "psi7Cube",
                         psi5, psi7_cube)
    published = difference(thirteen_left, thirteen_right)
    if published != array("SchoofPsi13PublishedData.lean", "coefficients"):
        raise ArithmeticError("classical recurrence does not match published Psi-13")

    namespace = "Cryptopals.SchoofPsi13ClassicalData"
    names = [name for name, *_ in operations]
    data = (
        "import SchoofPsi11ClassicalFinal\n"
        "import SchoofPsi13PublishedData\n\n"
        "/-! Intermediate coefficients of the classical eighth and thirteenth recurrences. -/\n"
        f"namespace {namespace}\n\n"
        "open Cryptopals.SchoofPsi7PublishedRecurrenceData\n"
        "open Cryptopals.SchoofPsi7PublishedData\n"
        "open Cryptopals.SchoofPsi11ElevenData\n"
        "open Cryptopals.SchoofIntBridge\n\n"
        f"abbrev field : Nat := {FIELD}\n"
        "def psi6 : List Int := Cryptopals.SchoofPsi11SixData.coefficients\n"
        "def psi7 : List Int := Cryptopals.SchoofPsi7PublishedData.coefficients\n\n"
        + "\n\n".join(f"def {name} : List Int := {list(value)}"
                      for name, _, _, _, value in operations)
        + f"\n\nend {namespace}\n"
    )
    put(LEAN / "SchoofPsi13ClassicalData.lean", data, args.check_lean)
    for index, (name, operation, left, right, _) in enumerate(operations):
        previous = "SchoofPsi13ClassicalData" if index == 0 else f"SchoofPsi13ClassicalStep{index - 1}"
        step = (
            f"import {previous}\n\n"
            "/-! One kernel-checked source recurrence product. -/\n"
            f"namespace Cryptopals.SchoofPsi13ClassicalStep{index}\n\n"
            f"open {namespace}\n"
            "open Cryptopals.SchoofPsi7PublishedRecurrenceData\n"
            "open Cryptopals.SchoofPsi11ElevenData\n"
            "open Cryptopals.SchoofIntBridge\n\n"
            f"theorem {name}_step : {operation} field {left} {right} = {name} := by\n"
            "  set_option maxRecDepth 8192 in\n"
            "  decide +kernel\n\n"
            f"end Cryptopals.SchoofPsi13ClassicalStep{index}\n"
        )
        put(LEAN / f"SchoofPsi13ClassicalStep{index}.lean", step, args.check_lean)
    final = (
        f"import SchoofPsi13ClassicalStep{len(operations) - 1}\n\n"
        "/-! The checked recurrence agrees with the independently supplied Psi-13 coefficients. -/\n"
        "namespace Cryptopals.SchoofPsi13ClassicalDifference\n\n"
        f"open {namespace}\n"
        "open Cryptopals.SchoofIntBridge\n\n"
        "theorem thirteen_difference :\n"
        "    sourceIntegerDifference field thirteenLeft thirteenRight =\n"
        "      Cryptopals.SchoofPsi13PublishedData.coefficients := by\n"
        "  set_option maxRecDepth 8192 in\n"
        "  decide +kernel\n\n"
        "end Cryptopals.SchoofPsi13ClassicalDifference\n"
    )
    put(LEAN / "SchoofPsi13ClassicalDifference.lean", final, args.check_lean)
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for name in ["SchoofPsi13ClassicalData", *[f"SchoofPsi13ClassicalStep{i}"
                for i in range(len(operations))], "SchoofPsi13ClassicalDifference"]:
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print(f"Generated {len(operations) + 1} checked Psi-13 recurrence steps")


if __name__ == "__main__":
    main()
