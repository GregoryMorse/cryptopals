"""Propose bounded certificates for the factored tenth-point X identity.

Python computes candidate lists; the generated Lean stages check all
coefficients before those lists can be used in a proof.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from generate_psi13_classical_source import array  # noqa: E402

from Python.Set8.division_polynomials import add, divide, multiply, negate  # noqa: E402
from Python.Set8.schoof import _TorsionRing  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi19TenAltReduced"
CHUNK = 3
FAMILIES = {"Cube": 91, "Slope": 97, "Core": 164}


def save(path: Path, source: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != source:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != source:
        path.write_text(source, encoding="utf-8")


def source_arrays() -> tuple[tuple[int, ...], tuple[int, ...]]:
    ring = _TorsionRing(FIELD, -95051, 11279326, (0,) * 1024 + (1,))
    origin = (ring.x, ring.y, ring.one)
    two = ring.double(origin)
    eight = ring.double(ring.double(two))
    def mul(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[int, ...]:
        return multiply(a, b, FIELD)
    psi8 = array("SchoofPsi13ClassicalData.lean", "psi8")
    psi8_sq = array("SchoofPsi17EightXData.lean", "psi8Sq")
    psi6 = array("SchoofPsi11SixData.lean", "coefficients")
    cube = mul(psi8_sq, psi8)
    slope = add(eight[1][0], negate(mul(two[1][0], cube), FIELD), FIELD)
    factor, remainder = divide(slope, psi6, FIELD)
    assert not remainder and mul(psi6, factor) == slope
    s = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2")
    q = array("SchoofPsi17EightXData.lean", "psi8SqPsi2")
    ten_square = array("SchoofPsi19ClassicalData.lean", "tenSquare")
    ten_cube = array("SchoofPsi19ClassicalData.lean", "tenCube")
    phi = array("SchoofPsi19TenAltData.lean", "phi10")
    core = add(
        add(mul(s, mul(factor, factor)), mul(s, mul(ten_cube, psi6)), FIELD),
        negate(mul((2,), mul(mul(two[0][0], q), ten_square)), FIELD),
        FIELD,
    )
    assert core == mul(phi, q)
    assert (len(cube), len(factor), len(core)) == (91, 81, 164)
    return cube, factor


def data_source(cube: tuple[int, ...], factor: tuple[int, ...]) -> str:
    return (
        "import SchoofPsi19TenAltPhiFinal\n"
        "import SchoofPsi17EightYData\n\n"
        f"namespace Cryptopals.{PREFIX}Data\n"
        f"def eCube : List ℤ := [{', '.join(map(str, cube))}]\n"
        f"def slopeFactor : List ℤ := [{', '.join(map(str, factor))}]\n"
        f"end Cryptopals.{PREFIX}Data\n"
    )


def expression(family: str) -> tuple[str, str]:
    if family == "Cube":
        return (
            "denote eCube",
            "denote Cryptopals.SchoofPsi17EightXData.psi8Sq * "
            "denote Cryptopals.SchoofPsi13ClassicalData.psi8",
        )
    if family == "Slope":
        return (
            "denote Cryptopals.SchoofPsi17EightYData.sourceY8 - "
            "denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * "
            "denote eCube",
            "denote Cryptopals.SchoofPsi11SixData.coefficients * "
            "denote slopeFactor",
        )
    return (
        "denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * "
        "denote slopeFactor ^ 2 + "
        "denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * "
        "(denote Cryptopals.SchoofPsi19ClassicalData.tenCube * "
        "denote Cryptopals.SchoofPsi11SixData.coefficients) - "
        "2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * "
        "denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * "
        "denote Cryptopals.SchoofPsi19ClassicalData.tenSquare",
        "denote Cryptopals.SchoofPsi19TenAltData.phi10 * "
        "denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2",
    )


def stage_source(family: str, stage: int) -> str:
    name = f"{PREFIX}{family}Stage{stage}"
    left, right = expression(family)
    if family == "Cube":
        arrays = [
            f"Cryptopals.{PREFIX}Data.eCube",
            "Cryptopals.SchoofPsi17EightXData.psi8Sq",
            "Cryptopals.SchoofPsi13ClassicalData.psi8",
        ]
    elif family == "Slope":
        arrays = [
            "Cryptopals.SchoofPsi17EightYData.sourceY8",
            "Cryptopals.SchoofPsi13ScalarData.two",
            f"Cryptopals.{PREFIX}Data.eCube",
            "Cryptopals.SchoofPsi11SixData.coefficients",
            f"Cryptopals.{PREFIX}Data.slopeFactor",
        ]
    else:
        arrays = [
            "Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2",
            f"Cryptopals.{PREFIX}Data.slopeFactor",
            "Cryptopals.SchoofPsi19ClassicalData.tenCube",
            "Cryptopals.SchoofPsi11SixData.coefficients",
            "Cryptopals.SchoofPsi13ScalarData.two",
            "Cryptopals.SchoofPsi17EightXData.psi8SqPsi2",
            "Cryptopals.SchoofPsi19ClassicalData.tenSquare",
            "Cryptopals.SchoofPsi19TenAltData.phi10",
        ]
    defs = ",\n    ".join(arrays)
    body = "\n".join(
        f"theorem coeff_{index} : ({left}).coeff {index} =\n"
        f"    ({right}).coeff {index} := by\n"
        "  simp [Polynomial.coeff_add, Polynomial.coeff_sub,\n"
        "    Polynomial.coeff_mul, pow_two,\n"
        f"    {defs},\n"
        "    denote, Cryptopals.SchoofIntBridge.castCoefficients]\n"
        "  decide\n"
        for index in range(stage * CHUNK,
                           min((stage + 1) * CHUNK, FAMILIES[family]))
    )
    return (
        f"import {PREFIX}Data\n\n"
        f"namespace Cryptopals.{name}\n"
        f"open Cryptopals.{PREFIX}Data\n"
        "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
        "open Polynomial\n"
        "set_option maxRecDepth 8192\n"
        "set_option maxHeartbeats 0\n\n"
        f"{body}\nend Cryptopals.{name}\n"
    )


def final_source(family: str) -> str:
    length = FAMILIES[family]
    stages = (length + CHUNK - 1) // CHUNK
    imports = "".join(
        f"import {PREFIX}{family}Stage{i}\n" for i in range(stages)
    )
    if family == "Slope":
        imports += f"import {PREFIX}CubeFinal\n"
    if family == "Core":
        imports += f"import {PREFIX}SlopeFinal\n"
    left, right = expression(family)
    cases = "".join(
        f"    · exact Cryptopals.{PREFIX}{family}Stage{i // CHUNK}.coeff_{i}\n"
        for i in range(length)
    )
    common = f"""{imports}
namespace Cryptopals.{PREFIX}{family}Final

open Cryptopals.{PREFIX}Data
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := {FIELD}

set_option maxRecDepth 8192
set_option maxHeartbeats 0

private theorem degree (coefficients : List ℤ) (n : ℕ)
    (positive : 0 < coefficients.length)
    (length : coefficients.length = n) :
    (denote coefficients).natDegree < n := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field coefficients)
      (by simp only [castCoefficients_length]; omega)
  simp only [castCoefficients_length] at h
  change (denote coefficients).natDegree < coefficients.length at h
  rw [length] at h
  exact h

theorem checked : {left} = {right} := by
  apply Polynomial.ext
  intro i
  by_cases within : i < {length}
  · interval_cases i
{cases}  ·
"""
    if family == "Cube":
        bounds = """    have a := degree eCube 91 (by decide) (by decide)
    have b := degree Cryptopals.SchoofPsi17EightXData.psi8Sq 61
      (by decide) (by decide)
    have c := degree Cryptopals.SchoofPsi13ClassicalData.psi8 31
      (by decide) (by decide)
    have mulBound := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi17EightXData.psi8Sq)
      (q := denote Cryptopals.SchoofPsi13ClassicalData.psi8)
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt (by omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)]
"""
    elif family == "Slope":
        bounds = """    have a := degree Cryptopals.SchoofPsi17EightYData.sourceY8 97
      (by decide) (by decide)
    have b := degree Cryptopals.SchoofPsi13ScalarData.two.y.constant 7
      (by decide) (by decide)
    have c := degree eCube 91 (by decide) (by decide)
    have d := degree Cryptopals.SchoofPsi11SixData.coefficients 17
      (by decide) (by decide)
    have e := degree slopeFactor 81 (by decide) (by decide)
    have leftMul := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi13ScalarData.two.y.constant)
      (q := denote eCube)
    have leftSub := Polynomial.natDegree_sub_le
      (denote Cryptopals.SchoofPsi17EightYData.sourceY8)
      (denote Cryptopals.SchoofPsi13ScalarData.two.y.constant *
        denote eCube)
    have rightMul := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi11SixData.coefficients)
      (q := denote slopeFactor)
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt (by omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)]
"""
    else:
        bounds = """    let S :=
      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2
    let L := denote slopeFactor
    let TC := denote Cryptopals.SchoofPsi19ClassicalData.tenCube
    let T6 := denote Cryptopals.SchoofPsi11SixData.coefficients
    let U := denote Cryptopals.SchoofPsi13ScalarData.two.x.constant
    let Q := denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2
    let TS := denote Cryptopals.SchoofPsi19ClassicalData.tenSquare
    let Phi := denote Cryptopals.SchoofPsi19TenAltData.phi10
    have hS : S.natDegree < 4 :=
      degree _ 4 (by decide) (by decide)
    have hL : L.natDegree < 81 :=
      degree _ 81 (by decide) (by decide)
    have hTC : TC.natDegree < 145 :=
      degree _ 145 (by decide) (by decide)
    have hT6 : T6.natDegree < 17 :=
      degree _ 17 (by decide) (by decide)
    have hU : U.natDegree < 5 :=
      degree _ 5 (by decide) (by decide)
    have hQ : Q.natDegree < 64 :=
      degree _ 64 (by decide) (by decide)
    have hTS : TS.natDegree < 97 :=
      degree _ 97 (by decide) (by decide)
    have hPhi : Phi.natDegree < 101 :=
      degree _ 101 (by decide) (by decide)
    have hTwo : (2 : Polynomial (ZMod field)).natDegree = 0 := by norm_num
    have pL := Polynomial.natDegree_pow_le (p := L) (n := 2)
    have m1 := Polynomial.natDegree_mul_le (p := S) (q := L ^ 2)
    have m2a := Polynomial.natDegree_mul_le (p := TC) (q := T6)
    have m2 := Polynomial.natDegree_mul_le (p := S) (q := TC * T6)
    have m3a := Polynomial.natDegree_mul_le (p := U) (q := Q)
    have m3b := Polynomial.natDegree_mul_le
      (p := (2 : Polynomial (ZMod field))) (q := U * Q)
    have m3 := Polynomial.natDegree_mul_le (p := 2 * (U * Q)) (q := TS)
    have sumBound := Polynomial.natDegree_add_le
      (S * L ^ 2) (S * (TC * T6))
    have diffBound := Polynomial.natDegree_sub_le
      (S * L ^ 2 + S * (TC * T6)) (2 * (U * Q) * TS)
    have rightBound := Polynomial.natDegree_mul_le (p := Phi) (q := Q)
    change (S * L ^ 2 + S * (TC * T6) - 2 * (U * Q) * TS).coeff i =
      (Phi * Q).coeff i
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt (by omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)]
"""
    return common + bounds + f"\nend Cryptopals.{PREFIX}{family}Final\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    cube, factor = source_arrays()
    lakefile = LEAN / "lakefile.toml"
    lake = lakefile.read_text(encoding="utf-8")
    blocks: list[tuple[str, str, int | None]] = [
        (f"{PREFIX}Data", data_source(cube, factor), None)
    ]
    for family, length in FAMILIES.items():
        stages = (length + CHUNK - 1) // CHUNK
        selected = range(stages) if args.all else sorted({0, stages // 2, stages - 1})
        blocks += [
            (
                f"{PREFIX}{family}Stage{i}",
                stage_source(family, i),
                6144 if family == "Core" and i >= 40 else 4096,
            )
            for i in selected
        ]
        if args.all:
            blocks.append((f"{PREFIX}{family}Final", final_source(family), None))
    for name, source, memory in blocks:
        save(LEAN / f"{name}.lean", source, args.check_lean)
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            lake += "\n" + block
            if memory is not None:
                lake += f'moreLeanArgs = ["-M", "{memory}"]\n'
        elif memory is not None:
            section = lake.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            cap = f'moreLeanArgs = ["-M", "{memory}"]\n'
            if cap not in section:
                if args.check_lean:
                    raise SystemExit(f"Missing {memory} MiB cap for {name}")
                old = next(
                    (line for line in section.splitlines(keepends=True)
                     if line.startswith("moreLeanArgs = ")),
                    None,
                )
                lake = lake.replace(block + old if old else block, block + cap)
    if not args.check_lean:
        lakefile.write_text(lake.rstrip() + "\n", encoding="utf-8")
    print(f"Generated {len(blocks)} reduced X modules")


if __name__ == "__main__":
    main()
