import SEAEtaModTwo
import Mathlib.Tactic

/-! A finite table for the order-three quotient of the eta-squared
character. The table is checked inside Lean against all of `SL₂(F₃)`; the
generator script is not a proof dependency. -/
namespace Cryptopals.SEAEtaModThree

open scoped MatrixGroups

private def entries (A : SL(2, ZMod 3)) : ℕ × ℕ × ℕ × ℕ :=
  ((A 0 0).val, (A 0 1).val, (A 1 0).val, (A 1 1).val)

private def classOne : List (ℕ × ℕ × ℕ × ℕ) := [
  (0,1,2,2), (0,2,1,1), (1,0,2,1), (1,1,0,1),
  (1,2,1,0), (2,0,1,2), (2,1,2,0), (2,2,0,2)]

private def classTwo : List (ℕ × ℕ × ℕ × ℕ) := [
  (0,1,2,1), (0,2,1,2), (1,0,1,1), (1,1,2,0),
  (1,2,0,1), (2,0,2,2), (2,1,0,2), (2,2,1,0)]

def exponent (A : SL(2, ZMod 3)) : ZMod 3 :=
  if entries A ∈ classOne then 1 else if entries A ∈ classTwo then 2 else 0

theorem exponent_one : exponent (1 : SL(2, ZMod 3)) = 0 := by decide

theorem exponent_mul (A B : SL(2, ZMod 3)) :
    exponent (A * B) = exponent A + exponent B := by
  decide +revert

theorem exponent_S :
    exponent (Matrix.SpecialLinearGroup.map (Int.castRingHom (ZMod 3))
      ModularGroup.S) = 0 := by decide

theorem exponent_T :
    exponent (Matrix.SpecialLinearGroup.map (Int.castRingHom (ZMod 3))
      ModularGroup.T) = 1 := by decide

end Cryptopals.SEAEtaModThree
