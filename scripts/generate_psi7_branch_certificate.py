"""Propose a quotient inverse for the published Ψ7 addition branch.

The producer is untrusted. Lean checks the inverse multiplication in the
manual polynomial quotient before using it at every division-polynomial root.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import divide, division_polynomial
from Python.Set8.schoof import _TorsionComponent
from scripts.generate_psi7_bezout import bezout

P = 233970423115425145524320034830162017933
A, B = -95051, 11279326


def lean_list(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(str(value) for value in values) + "]"


def lean_pair(value: tuple[tuple[int, ...], tuple[int, ...]]) -> str:
    return f"⟨{lean_list(value[0])}, {lean_list(value[1])}⟩"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()

    modulus = division_polynomial(7, A, B, P)
    ring = _TorsionComponent(P, A, B, modulus)
    first, second = ring.frobenius_points(P)
    h = ring.sub(ring.x, second[0])
    if h[1]:
        raise ArithmeticError("the addition branch must be a polynomial")
    gcd, _, witness = bezout(list(modulus), list(h[0]))
    if gcd != [1]:
        raise ArithmeticError("addition branch is not a unit")
    inverse = divide(tuple(witness), modulus, P)[1]
    if ring.polys.mul(h[0], inverse) != (1,):
        raise ArithmeticError("proposed quotient inverse failed")

    doubled = ring.double(first)
    candidate = ring.double(doubled)

    def pair_inverse(value: tuple[tuple[int, ...], tuple[int, ...]]):
        norm = ring._norm(value)
        unit, _, witness = bezout(list(modulus), list(norm))
        if unit != [1]:
            raise ArithmeticError("projective branch value is not a unit")
        inverse_norm = divide(tuple(witness), modulus, P)[1]
        conjugate = (value[0], ring.polys.neg(value[1]))
        result = ring.mul(conjugate, (inverse_norm, ()))
        if ring.mul(value, result) != ring.one:
            raise ArithmeticError("projective pair inverse failed")
        return result

    first_y_inverse = pair_inverse(first[1])
    doubled_y_inverse = pair_inverse(doubled[1])
    candidate_z_inverse = pair_inverse(candidate[2])

    values = ", ".join(str(value) for value in inverse)
    content = f'''import SchoofPsi7JacobianSource

/-! Untrusted inverse data; the quotient multiplication is kernel-checked. -/
namespace Cryptopals.SchoofPsi7BranchData

def addHInverse : List ℤ := [{values}]
def firstYInverse : Cryptopals.SchoofTorsionRing.Pair (List ℤ) :=
  {lean_pair(first_y_inverse)}
def doubledYInverse : Cryptopals.SchoofTorsionRing.Pair (List ℤ) :=
  {lean_pair(doubled_y_inverse)}
def candidateZInverse : Cryptopals.SchoofTorsionRing.Pair (List ℤ) :=
  {lean_pair(candidate_z_inverse)}

theorem add_h_inverse_checked :
    Cryptopals.SchoofPsi7PowerCompute.mulMod
      Cryptopals.SchoofPsi7ScanData.addH.constant addHInverse = [1] := by
  decide +kernel

theorem add_h_is_simple_difference :
    Cryptopals.SchoofPsi7JacobianSource.pairSub
      Cryptopals.SchoofPsi7JacobianSource.origin.x
      Cryptopals.SchoofPsi7JacobianSource.second.x =
        Cryptopals.SchoofPsi7ScanData.addH := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

theorem add_h_pure :
    Cryptopals.SchoofPsi7ScanData.addH.timesY = [] := by decide

theorem first_y_inverse_checked :
    Cryptopals.SchoofPsi7JacobianSource.pairMul
      Cryptopals.SchoofPsi7JacobianSource.first.y firstYInverse =
        ⟨[1], []⟩ := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

theorem doubled_y_inverse_checked :
    Cryptopals.SchoofPsi7JacobianSource.pairMul
      Cryptopals.SchoofPsi7JacobianSource.doubled.y doubledYInverse =
        ⟨[1], []⟩ := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

theorem candidate_z_inverse_checked :
    Cryptopals.SchoofPsi7JacobianSource.pairMul
      Cryptopals.SchoofPsi7ScanData.candidateZ candidateZInverse =
        ⟨[1], []⟩ := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi7BranchData
'''
    output = ROOT / "lean" / "SchoofPsi7BranchData.lean"
    if args.check_lean:
        if output.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {output}")
    else:
        output.write_text(content, encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
