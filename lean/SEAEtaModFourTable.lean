import SEAEtaModSix
import Mathlib.Tactic

/-! A compact Gauss-decomposition formula for the order-four character of
`SL₂(ℤ/4ℤ)`. For odd upper-left entry, use lower/diagonal/upper factors;
otherwise multiply by `S⁻¹` to obtain an odd upper-left entry. Every group
law is checked inside Lean over the finite ring. -/
namespace Cryptopals.SEAEtaModFour

open scoped MatrixGroups

def exponent (A : SL(2, ZMod 4)) : ZMod 4 :=
  if (A 0 0).val % 2 = 1 then
    A 0 0 * (A 0 1 - A 1 0) + (if A 0 0 = 3 then 2 else 0)
  else
    1 + A 1 0 * (A 1 1 + A 0 0) + (if A 1 0 = 3 then 2 else 0)

theorem exponent_one : exponent (1 : SL(2, ZMod 4)) = 0 := by decide

theorem exponent_mul (A B : SL(2, ZMod 4)) :
    exponent (A * B) = exponent A + exponent B := by
  decide +revert

theorem exponent_S :
    exponent (Matrix.SpecialLinearGroup.map (Int.castRingHom (ZMod 4))
      ModularGroup.S) = 1 := by decide

theorem exponent_T :
    exponent (Matrix.SpecialLinearGroup.map (Int.castRingHom (ZMod 4))
      ModularGroup.T) = 1 := by decide

end Cryptopals.SEAEtaModFour
