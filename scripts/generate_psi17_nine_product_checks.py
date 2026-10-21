"""Generate bounded Lean coefficient checks for the two reduced 9P products."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import multiply  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402
from generate_psi13_scan import lean_list  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi17NineProducts"
CHUNK = 3
STAGES = 49


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument("--stage-count", type=int, default=STAGES)
    args = parser.parse_args()
    if not 1 <= args.stage_count <= STAGES:
        raise SystemExit("stage-count must be between 1 and 49")
    q = array("SchoofPsi17NineRData.lean", "quotient")
    s = array("SchoofPsi17EightXData.lean", "psi8SqPsi2")
    n = array("SchoofPsi17ClassicalData.lean", "nineSquare")
    q_square = multiply(q, q, FIELD)
    factor_product = multiply(s, n, FIELD)
    if len(q_square) != 145 or len(factor_product) != 144:
        raise ArithmeticError("unexpected reduced product lengths")
    data = (
        "import SchoofPsi17NineRData\n"
        "import SchoofPsi17EightXFinal\n\n"
        "/-! Untrusted product arrays checked by independently compiled coefficients. -/\n"
        f"namespace Cryptopals.{PREFIX}Data\n\n"
        "open Cryptopals.SchoofPsi17NineRData (quotient)\n"
        "open Cryptopals.SchoofPsi17EightXData (psi8SqPsi2)\n"
        "open Cryptopals.SchoofPsi17ClassicalData (nineSquare)\n"
        "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
        "open Polynomial\n\n"
        f"private abbrev field : Nat := {FIELD}\n\n"
        f"def qSquare : List Int := {lean_list(q_square)}\n"
        f"def factorProduct : List Int := {lean_list(factor_product)}\n\n"
        "noncomputable def qTarget : Polynomial (ZMod field) :=\n"
        "  denote quotient * denote quotient\n"
        "noncomputable def factorTarget : Polynomial (ZMod field) :=\n"
        "  denote psi8SqPsi2 * denote nineSquare\n\n"
        f"end Cryptopals.{PREFIX}Data\n"
    )
    save(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    for stage in range(args.stage_count):
        start, stop = stage * CHUNK, min((stage + 1) * CHUNK, 145)
        name = f"{PREFIX}CoeffStage{stage}"
        body = ""
        for i in range(start, stop):
            body += (
                f"theorem q_{i} : qTarget.coeff {i} = (denote qSquare).coeff {i} := by\n"
                "  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,\n"
                "    denote, castCoefficients]\n"
                "  decide\n\n"
            )
            if i < 144:
                body += (
                    f"theorem factor_{i} : factorTarget.coeff {i} = "
                    f"(denote factorProduct).coeff {i} := by\n"
                    "  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,\n"
                    "    nineSquare, factorProduct, denote, castCoefficients]\n"
                    "  decide\n\n"
                )
        source = (
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{name}\n\n"
            f"open Cryptopals.{PREFIX}Data\n"
            "open Cryptopals.SchoofPsi17NineRData (quotient)\n"
            "open Cryptopals.SchoofPsi17EightXData (psi8SqPsi2)\n"
            "open Cryptopals.SchoofPsi17ClassicalData (nineSquare)\n"
            "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Cryptopals.SchoofTorsionRing\n"
            "open Polynomial\n\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            + body + f"end Cryptopals.{name}\n"
        )
        save(LEAN / f"{name}.lean", source, args.check_lean)
    if args.stage_count == STAGES:
        imports = "".join(f"import {PREFIX}CoeffStage{i}\n" for i in range(STAGES))
        qcases = "".join(
            f"    · exact Cryptopals.{PREFIX}CoeffStage{i // CHUNK}.q_{i}\n"
            for i in range(145))
        fcases = "".join(
            f"    · exact Cryptopals.{PREFIX}CoeffStage{i // CHUNK}.factor_{i}\n"
            for i in range(144))
        source = (
            imports + "\n"
            f"namespace Cryptopals.{PREFIX}Final\n\n"
            f"open Cryptopals.{PREFIX}Data\n"
            "open Cryptopals.SchoofPsi17NineRData (quotient)\n"
            "open Cryptopals.SchoofPsi17EightXData (psi8SqPsi2)\n"
            "open Cryptopals.SchoofPsi17ClassicalData (nineSquare)\n"
            "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Cryptopals.SchoofTorsionRing\n"
            "open Polynomial\n\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"private abbrev field : Nat := {FIELD}\n\n"
            "theorem qTarget_natDegree_lt : qTarget.natDegree < 145 := by\n"
            "  have h := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field quotient) (by decide)\n"
            "  simp only [castCoefficients_length] at h\n"
            "  have len : quotient.length = 73 := by decide\n"
            "  rw [len] at h\n"
            "  change (denote quotient).natDegree < 73 at h\n"
            "  have hm := Polynomial.natDegree_mul_le\n"
            "    (p := denote quotient) (q := denote quotient)\n"
            "  unfold qTarget\n"
            "  omega\n\n"
            "theorem qSquare_natDegree_lt : (denote qSquare).natDegree < 145 := by\n"
            "  have h := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field qSquare) (by decide)\n"
            "  simp only [castCoefficients_length] at h\n"
            "  have len : qSquare.length = 145 := by decide\n"
            "  rw [len] at h\n"
            "  exact h\n\n"
            "theorem factorTarget_natDegree_lt : factorTarget.natDegree < 144 := by\n"
            "  have hs := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field psi8SqPsi2) (by decide)\n"
            "  have hn := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field nineSquare) (by decide)\n"
            "  simp only [castCoefficients_length] at hs hn\n"
            "  have lens : psi8SqPsi2.length = 64 ∧ nineSquare.length = 81 := by decide\n"
            "  rcases lens with ⟨ls, ln⟩\n"
            "  rw [ls] at hs\n"
            "  rw [ln] at hn\n"
            "  change (denote psi8SqPsi2).natDegree < 64 at hs\n"
            "  change (denote nineSquare).natDegree < 81 at hn\n"
            "  have hm := Polynomial.natDegree_mul_le\n"
            "    (p := denote psi8SqPsi2) (q := denote nineSquare)\n"
            "  unfold factorTarget\n"
            "  omega\n\n"
            "theorem factorProduct_natDegree_lt : (denote factorProduct).natDegree < 144 := by\n"
            "  have h := fromCoefficients_natDegree_lt_length\n"
            "    (castCoefficients field factorProduct) (by decide)\n"
            "  simp only [castCoefficients_length] at h\n"
            "  have len : factorProduct.length = 144 := by decide\n"
            "  rw [len] at h\n"
            "  exact h\n\n"
            "theorem q_product : qTarget = denote qSquare := by\n"
            "  apply Polynomial.ext\n"
            "  intro i\n"
            "  by_cases within : i < 145\n"
            "  · interval_cases i\n" + qcases +
            "  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      (by have h := qTarget_natDegree_lt; omega),\n"
            "      Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      (by have h := qSquare_natDegree_lt; omega)]\n\n"
            "theorem factor_product : factorTarget = denote factorProduct := by\n"
            "  apply Polynomial.ext\n"
            "  intro i\n"
            "  by_cases within : i < 144\n"
            "  · interval_cases i\n" + fcases +
            "  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      (by have h := factorTarget_natDegree_lt; omega),\n"
            "      Polynomial.coeff_eq_zero_of_natDegree_lt\n"
            "      (by have h := factorProduct_natDegree_lt; omega)]\n\n"
            f"end Cryptopals.{PREFIX}Final\n"
        )
        save(LEAN / f"{PREFIX}Final.lean", source, args.check_lean)
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for name in (f"{PREFIX}Data",
                 *(f"{PREFIX}CoeffStage{i}" for i in range(args.stage_count)),
                 *((f"{PREFIX}Final",) if args.stage_count == STAGES else ())):
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {name}")
            content += "\n" + block
        if "CoeffStage" in name:
            cap = 'moreLeanArgs = ["-M", "3072"]\n'
            section = content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            if cap not in section:
                if args.check_lean:
                    raise SystemExit(f"Missing memory cap: {name}")
                content = content.replace(block, block + cap)
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print(f"Generated {args.stage_count} of 49 product certificate stages")


if __name__ == "__main__":
    main()
