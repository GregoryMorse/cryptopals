"""Generate checked polynomial stages for the published curve's 8P X formula."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import add, multiply, negate  # noqa: E402
from Python.Set8.schoof import _TorsionRing  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402
from generate_psi13_scan import lean_list  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi17EightX"


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    p = FIELD
    ring = _TorsionRing(p, -95051, 11279326, (0,) * 256 + (1,))
    origin = (ring.x, ring.y, ring.one)
    four = ring.double(ring.double(origin))
    eight = ring.double(four)
    psi4_square = array("SchoofPsi7PublishedRecurrenceData.lean", "psi4Square")
    psi2 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2")
    psi8 = array("SchoofPsi13ClassicalData.lean", "psi8")
    psi9 = array("SchoofPsi17ClassicalData.lean", "psi9")
    psi7 = array("SchoofPsi7PublishedData.lean", "coefficients")
    values: dict[str, tuple[int, ...]] = {}
    steps: list[tuple[str, str]] = []

    def mul(name: str, left: str, right: str,
            a: tuple[int, ...], b: tuple[int, ...]) -> tuple[int, ...]:
        values[name] = multiply(a, b, p)
        steps.append((name, f"multiplyIntegerLoops field {left} {right}"))
        return values[name]

    def scale(name: str, scalar: int, source: str,
              value: tuple[int, ...]) -> tuple[int, ...]:
        return mul(name, f"[{scalar}]", source, (scalar,), value)

    def sum_(name: str, left: str, right: str,
             a: tuple[int, ...], b: tuple[int, ...]) -> tuple[int, ...]:
        values[name] = add(a, b, p)
        steps.append((name, f"sourceIntegerAdd field {left} {right}"))
        return values[name]

    def diff(name: str, left: str, right: str,
             a: tuple[int, ...], b: tuple[int, ...]) -> tuple[int, ...]:
        values[name] = add(a, negate(b, p), p)
        steps.append((name, f"sourceIntegerDifference field {left} {right}"))
        return values[name]

    x4, y4 = four[0][0], four[1][0]
    z4_sq = mul("z4Sq", "psi4Square", "psi2", psi4_square, psi2)
    z4_fourth = mul("z4Fourth", "z4Sq", "z4Sq", z4_sq, z4_sq)
    x4_sq = mul("x4Sq", "four.x.constant", "four.x.constant", x4, x4)
    three_x4_sq = scale("threeX4Sq", 3, "x4Sq", x4_sq)
    az4_fourth = scale("aZ4Fourth", -95051, "z4Fourth", z4_fourth)
    m = sum_("m", "threeX4Sq", "aZ4Fourth", three_x4_sq, az4_fourth)
    m_sq = mul("mSq", "m", "m", m, m)
    y4_sq = mul("y4Sq", "four.y.constant", "four.y.constant", y4, y4)
    x4_y4_sq = mul("x4Y4Sq", "four.x.constant", "y4Sq", x4, y4_sq)
    eight_x4_y4_sq = scale("eightX4Y4Sq", 8, "x4Y4Sq", x4_y4_sq)
    source_phi8 = diff("sourcePhi8", "mSq", "eightX4Y4Sq",
                       m_sq, eight_x4_y4_sq)
    psi8_sq = mul("psi8Sq", "psi8", "psi8", psi8, psi8)
    psi8_sq_psi2 = mul("psi8SqPsi2", "psi8Sq", "psi2", psi8_sq, psi2)
    x_psi8_sq_psi2 = mul("xPsi8SqPsi2", "[0, 1]", "psi8SqPsi2",
                           (0, 1), psi8_sq_psi2)
    psi9_psi7 = mul("psi9Psi7", "psi9", "psi7", psi9, psi7)
    classical_phi8 = diff("classicalPhi8", "xPsi8SqPsi2", "psi9Psi7",
                          x_psi8_sq_psi2, psi9_psi7)
    if source_phi8 != classical_phi8 or source_phi8 != eight[0][0]:
        raise ArithmeticError("source 8P X differs from classical Φ8")
    if eight[0][1]:
        raise ArithmeticError("source 8P X unexpectedly contains y")

    data = (
        "import SchoofPsi17FourClassical\n"
        "import SchoofPsi17ClassicalFinal\n\n"
        "/-! Untrusted intermediate arrays, separately checked by Lean. -/\n"
        f"namespace Cryptopals.{PREFIX}Data\n\n"
        + "\n".join(f"def {name} : List Int := {lean_list(value)}"
                    for name, value in values.items())
        + f"\n\nend Cryptopals.{PREFIX}Data\n"
    )
    save(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    names = []
    for index, (name, expression) in enumerate(steps):
        module = f"{PREFIX}Step{index}"
        content = (
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{module}\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Cryptopals.SchoofPsi13ScalarData (four)\n"
            "open Cryptopals.SchoofPsi7PublishedRecurrenceData "
            "(psi2 psi4Square)\n"
            "open Cryptopals.SchoofPsi13ClassicalData (psi8)\n"
            "open Cryptopals.SchoofPsi17ClassicalData (psi9)\n"
            "open Cryptopals.SchoofPsi7PublishedData "
            "(coefficients)\n"
            f"open Cryptopals.{PREFIX}Data\n"
            f"private abbrev field : Nat := {FIELD}\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"theorem checked : {expression.replace('psi7', 'Cryptopals.SchoofPsi7PublishedData.coefficients')} = {name} := by\n"
            "  decide +kernel\n\n"
            f"end Cryptopals.{module}\n"
        )
        save(LEAN / f"{module}.lean", content, args.check_lean)
        names.append(module)

    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for name in (f"{PREFIX}Data", *names):
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {name}")
            content += "\n" + block
        if name in names:
            cap = 'moreLeanArgs = ["-M", "4096"]\n'
            section = content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            if cap not in section:
                if args.check_lean:
                    raise SystemExit(f"Missing memory cap: {name}")
                content = content.replace(block, block + cap)
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print(f"Generated {len(steps)} polynomial 8P X stages")


if __name__ == "__main__":
    main()
