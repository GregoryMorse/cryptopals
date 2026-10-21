"""Propose source and reciprocal certificates for an odd Schoof prime.

The Python arithmetic only produces arrays. Lean checks the coefficient,
inverse, and quotient-operation claims before they can be used in proofs.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402


FIELD = 233970423115425145524320034830162017933
A, B = -95051, 11279326


def lean_list(values: tuple[int, ...] | list[int]) -> str:
    return "[" + ", ".join(map(str, values)) + "]"


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ell", type=int)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    ell = args.ell
    if ell < 3 or ell % 2 == 0 or ell == FIELD:
        raise ValueError("ell must be an odd auxiliary prime distinct from the field")
    if any(ell % divisor == 0 for divisor in range(3, int(ell**0.5) + 1, 2)):
        raise ValueError("ell must be prime")
    degree = (ell * ell - 1) // 2
    coefficients = division_polynomial(ell, A, B, FIELD)
    if len(coefficients) != degree + 1 or coefficients[-1] != ell:
        raise ArithmeticError("unexpected odd division-polynomial degree or lead")
    inverse_lead = pow(ell, -1, FIELD)
    monic = tuple(coefficient * inverse_lead % FIELD for coefficient in coefficients)
    reversed_modulus = monic[::-1]
    reciprocal = [1]
    for index in range(1, degree + 1):
        reciprocal.append(
            -sum(
                reversed_modulus[offset] * reciprocal[index - offset]
                for offset in range(1, index + 1)
            ) % FIELD
        )
    prefix = f"SchoofPsi{ell}"
    namespace = f"Cryptopals.{prefix}"
    data = f"""import SchoofTorsionRing

/-! Untrusted source coefficients for the published Ψ{ell}. -/
namespace {namespace}PublishedData

def coefficients : List Int := {lean_list(coefficients)}

end {namespace}PublishedData
"""
    compute = f"""import {prefix}PublishedData
import SchoofIntegerCertificate
import PrattField

/-! Source-shaped Ψ{ell} quotient arithmetic. -/
namespace {namespace}PowerCompute

set_option maxRecDepth 8192

abbrev field : ℕ := {FIELD}
abbrev inverseLead : ℤ := {inverse_lead}
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using Cryptopals.PrattField.published_field_prime_literal⟩

def initial : List ℤ :=
  {namespace}PublishedData.coefficients.dropLast

def mulMod (left right : List ℤ) : List ℤ :=
  Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce
    field initial {ell} inverseLead
    (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field left right)

noncomputable def denote
    {{E : Type*}} [Field E] (hom : ZMod field →+* E)
    (x : E) (value : List ℤ) : E :=
  (Cryptopals.SchoofTorsionRing.fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients field value)).eval₂ hom x

theorem inverse_lead_mod_field :
    ({ell} : ZMod field) * (inverseLead : ZMod field) = 1 := by decide

theorem mulMod_at_root
    {{E : Type*}} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List ℤ)
    (root : (Cryptopals.SchoofTorsionRing.fromCoefficients
      (Cryptopals.SchoofIntBridge.castCoefficients field
        (Cryptopals.SchoofIntBridge.normalizeIntegerCoefficients
          field (initial ++ [{ell}]) inverseLead))).eval₂ hom x = 0) :
    denote hom x (mulMod left right) =
      denote hom x left * denote hom x right := by
  unfold denote mulMod
  rw [Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce_at_root
    field hom initial _ {ell} inverseLead x inverse_lead_mod_field root]
  rw [Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Polynomial.eval₂_mul]

theorem denote_x
    {{E : Type*}} [Field E] (hom : ZMod field →+* E) (x : E) :
    denote hom x [0, 1] = x := by
  simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

end {namespace}PowerCompute
"""
    modulus = f"""import SchoofNewtonOutput
import {prefix}PowerCompute

/-! Kernel-checked monic Ψ{ell} quotient modulus and reciprocal cells. -/
namespace {namespace}FastModulus

set_option maxRecDepth 8192
set_option maxHeartbeats 0

def modulus : List Int := {lean_list(monic)}
def inverse : List Int := {lean_list(reciprocal)}

theorem modulus_monic : modulus.getLast? = some 1 := by decide

theorem inverse_low_cells :
    ((Cryptopals.SchoofKaratsuba.karatsuba modulus.reverse inverse).take {degree}).map
      (fun value => value % ({FIELD} : Int)) =
        1 :: List.replicate {degree - 1} 0 := by
  decide +kernel

end {namespace}FastModulus
"""
    outputs = {
        f"{prefix}PublishedData.lean": data,
        f"{prefix}PowerCompute.lean": compute,
        f"{prefix}FastModulus.lean": modulus,
    }
    if ell != 11:
        # The specialization is only a proposal: the resulting Lean module
        # rechecks the reciprocal, exact remainder, and rootwise operations.
        proof = (ROOT / "lean" / "SchoofPsi11FastProof.lean").read_text(
            encoding="utf-8"
        ).replace("SchoofPsi11", prefix)
        for old, new in ((120, 2 * degree), (61, degree + 1),
                         (60, degree), (59, degree - 1), (11, ell)):
            proof = re.sub(rf"(?<!\d){old}(?!\d)", str(new), proof)
        outputs[f"{prefix}FastProof.lean"] = proof
    for name, content in outputs.items():
        save(ROOT / "lean" / name, content, args.check_lean)
    print(f"Generated Psi-{ell} source ({degree} coefficients) and reciprocal")


if __name__ == "__main__":
    main()
