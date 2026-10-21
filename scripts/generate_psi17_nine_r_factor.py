"""Generate small candidate certificates for the 9P addition-slope factor."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import add, divide, multiply, negate  # noqa: E402
from Python.Set8.schoof import _TorsionRing  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402
from generate_psi13_scan import lean_list  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi17NineR"
SEVEN_BOUND = 97
SEVEN_CHUNK = 3


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument("--stage-count", type=int, default=33)
    args = parser.parse_args()
    if not 1 <= args.stage_count <= 33:
        raise SystemExit("stage-count must be between 1 and 33")
    p = FIELD
    ring = _TorsionRing(p, -95051, 11279326, (0,) * 256 + (1,))
    origin = (ring.x, ring.y, ring.one)
    eight = ring.double(ring.double(ring.double(origin)))
    y8 = array("SchoofPsi17EightYData.lean", "sourceY8")
    psi7 = array("SchoofPsi7PublishedData.lean", "coefficients")
    psi8 = array("SchoofPsi13ClassicalData.lean", "psi8")
    psi2 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2")
    eight_cube = array("SchoofPsi17ClassicalData.lean", "eightCube")
    psi2_square = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2Square")
    cubic = (11279326, -95051, 0, 1)
    mul = lambda left, right: multiply(left, right, p)
    r = add(y8, negate(mul(mul(mul(eight[2][1], eight[2][1]),
                              eight[2][1]), mul(cubic, cubic)), p), p)
    quotient, remainder = divide(r, psi7, p)
    if remainder or mul(psi7, quotient) != r:
        raise ArithmeticError("r is not exactly divisible by Psi7")
    eight_product = mul(eight_cube, psi2_square)
    seven_product = mul(psi7, quotient)
    double_y8 = add(y8, y8, p)
    if add(double_y8, negate(eight_product, p), p) != add(
            seven_product, seven_product, p):
        raise ArithmeticError("doubled r-factor certificate does not balance")

    data = (
        "import SchoofPsi17EightYData\n"
        "import SchoofPsi17ClassicalFinal\n\n"
        "/-! Untrusted arrays; the following Lean modules check their uses. -/\n"
        f"namespace Cryptopals.{PREFIX}Data\n\n"
        f"def quotient : List Int := {lean_list(quotient)}\n"
        f"def eightProduct : List Int := {lean_list(eight_product)}\n"
        f"def sevenProduct : List Int := {lean_list(seven_product)}\n\n"
        "noncomputable def sevenTarget : Polynomial (ZMod "
        f"{FIELD}) :=\n"
        "  Cryptopals.SchoofPsi7PublishedBase.denote "
        "Cryptopals.SchoofPsi7PublishedData.coefficients *\n"
        "    Cryptopals.SchoofPsi7PublishedBase.denote quotient\n\n"
        f"end Cryptopals.{PREFIX}Data\n"
    )
    save(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    common = (
        "open Cryptopals.SchoofIntBridge\n"
        "open Cryptopals.SchoofPsi17ClassicalData (eightCube)\n"
        "open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2Square)\n"
        "open Cryptopals.SchoofPsi17EightYData (sourceY8)\n"
        f"open Cryptopals.{PREFIX}Data\n"
        f"private abbrev field : Nat := {FIELD}\n"
        "set_option maxRecDepth 8192\n"
        "set_option maxHeartbeats 0\n\n"
    )
    modules = {
        "EightProduct":
            "multiplyIntegerLoops field eightCube psi2Square = eightProduct",
        "Balance":
            "sourceIntegerDifference field\n"
            "      (sourceIntegerAdd field sourceY8 sourceY8)\n"
            "      eightProduct =\n"
            "    sourceIntegerAdd field sevenProduct sevenProduct",
    }
    for suffix, statement in modules.items():
        name = f"{PREFIX}{suffix}"
        content = (
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{name}\n\n"
            + common +
            f"theorem checked : {statement} := by\n"
            "  decide +kernel\n\n"
            f"end Cryptopals.{name}\n"
        )
        save(LEAN / f"{name}.lean", content, args.check_lean)
    for stage in range(args.stage_count):
        start = stage * SEVEN_CHUNK
        stop = min(start + SEVEN_CHUNK, SEVEN_BOUND)
        name = f"{PREFIX}SevenCoeffStage{stage}"
        theorems = "\n".join(
            f"theorem coeff_{i} : sevenTarget.coeff {i} = "
            f"(denote sevenProduct).coeff {i} := by\n"
            "  simp [sevenTarget, Polynomial.coeff_mul,\n"
            "    Cryptopals.SchoofPsi7PublishedData.coefficients,\n"
            "    quotient, sevenProduct, denote, castCoefficients]\n"
            "  decide\n" for i in range(start, stop))
        source = (
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{name}\n\n"
            f"open Cryptopals.{PREFIX}Data\n"
            "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Cryptopals.SchoofTorsionRing\n"
            "open Polynomial\n\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            + theorems + "\n"
            f"end Cryptopals.{name}\n"
        )
        save(LEAN / f"{name}.lean", source, args.check_lean)
    if args.stage_count == 33:
        imports = "".join(
            f"import {PREFIX}SevenCoeffStage{i}\n" for i in range(33))
        cases = "".join(
            f"    · exact Cryptopals.{PREFIX}SevenCoeffStage{i // SEVEN_CHUNK}.coeff_{i}\n"
            for i in range(SEVEN_BOUND))
        source = (
            imports + "\n"
            f"namespace Cryptopals.{PREFIX}SevenFinal\n\n"
            f"open Cryptopals.{PREFIX}Data\n"
            "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Cryptopals.SchoofTorsionRing\n"
            "open Polynomial\n\n"
            f"private abbrev field : Nat := {FIELD}\n\n"
            "theorem target_natDegree_lt : sevenTarget.natDegree < 97 := by\n"
            "  have h7 := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field\n"
            "      Cryptopals.SchoofPsi7PublishedData.coefficients) (by decide)\n"
            "  have hq := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field quotient) (by decide)\n"
            "  simp only [castCoefficients_length] at h7 hq\n"
            "  have l7 : Cryptopals.SchoofPsi7PublishedData.coefficients.length = 25 := by decide\n"
            "  have lq : quotient.length = 73 := by decide\n"
            "  rw [l7] at h7\n"
            "  rw [lq] at hq\n"
            "  change (denote Cryptopals.SchoofPsi7PublishedData.coefficients).natDegree < 25 at h7\n"
            "  change (denote quotient).natDegree < 73 at hq\n"
            "  have hm := Polynomial.natDegree_mul_le\n"
            "    (p := denote Cryptopals.SchoofPsi7PublishedData.coefficients)\n"
            "    (q := denote quotient)\n"
            "  unfold sevenTarget\n"
            "  omega\n\n"
            "theorem product_natDegree_lt : (denote sevenProduct).natDegree < 97 := by\n"
            "  have h := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field sevenProduct) (by decide)\n"
            "  simp only [castCoefficients_length] at h\n"
            "  have len : sevenProduct.length = 97 := by decide\n"
            "  rw [len] at h\n"
            "  exact h\n\n"
            "theorem checked : sevenTarget = denote sevenProduct := by\n"
            "  apply Polynomial.ext\n"
            "  intro n\n"
            "  by_cases within : n < 97\n"
            "  · interval_cases n\n" + cases +
            "  · have outside : 97 ≤ n := by omega\n"
            "    rw [Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      (by have h := target_natDegree_lt; omega),\n"
            "      Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      (by have h := product_natDegree_lt; omega)]\n\n"
            f"end Cryptopals.{PREFIX}SevenFinal\n"
        )
        save(LEAN / f"{PREFIX}SevenFinal.lean", source, args.check_lean)
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for name in (f"{PREFIX}Data", *(f"{PREFIX}{s}" for s in modules),
                 *(f"{PREFIX}SevenCoeffStage{i}" for i in range(args.stage_count)),
                 *((f"{PREFIX}SevenFinal",) if args.stage_count == 33 else ())):
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {name}")
            content += "\n" + block
        if name.endswith("EightProduct") or "SevenCoeffStage" in name:
            cap = ('moreLeanArgs = ["-M", "4096"]\n'
                   if name.endswith("EightProduct") else
                   'moreLeanArgs = ["-M", "3072"]\n')
            section = content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            if cap not in section:
                if args.check_lean:
                    raise SystemExit(f"Missing memory cap: {name}")
                content = content.replace(block, block + cap)
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print(f"Generated ninth-slope factor checks and {args.stage_count} of 33 product stages")


if __name__ == "__main__":
    main()
