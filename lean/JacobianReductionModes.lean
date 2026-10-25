import IntegerJacobianScalar

set_option autoImplicit false

/-! Exact integer-coordinate equality of the two fourth-power reduction
choices used by Python and C#. Equality covers all raw Nat inputs. -/
namespace Cryptopals.JacobianReductionModes

open IntegerJacobianArithmetic AffineCanonicalCoordinates

variable (p : Nat) [Fact (Nat.Prime p)]

theorem slope_choice (a : Int) (xx zz : Nat) (left right : Bool) :
    normalize p (3 * (xx : Int) + a * fourth p zz left) =
      normalize p (3 * (xx : Int) + a * fourth p zz right) := by
  rw [normalize_value, normalize_value]
  apply congrArg ZMod.val
  simp only [Int.cast_add, Int.cast_mul, Int.cast_ofNat, Int.cast_natCast, fourth_field]

theorem double_choice (a : Int) (infinityY : Nat) (point : Point) (left right : Bool) :
    doubleCoordinates p a infinityY left point = doubleCoordinates p a infinityY right point := by
  unfold doubleCoordinates
  split_ifs
  · rfl
  · dsimp only
    rw [slope_choice p a (normalize p ((point.x : Int) * point.x))
      (normalize p ((point.z : Int) * point.z)) left right]

theorem add_choice (a : Int) (infinityY : Nat) (point : Point) (base : Option (Nat × Nat)) (left right : Bool) :
    addFixed p a infinityY left point base = addFixed p a infinityY right point base := by
  cases base with
  | none => rfl
  | some pair =>
      unfold addFixed
      dsimp only
      split_ifs
      · rfl
      · exact double_choice p a infinityY point left right
      · rfl
      · rfl

end Cryptopals.JacobianReductionModes
