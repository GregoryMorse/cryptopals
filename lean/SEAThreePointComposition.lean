import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.VariableChange

set_option autoImplicit false

/-! Functoriality of the point equivalence for successive admissible
changes of elliptic-curve coordinates. -/
namespace Cryptopals.SEAThreePointComposition

open WeierstrassCurve.Affine

private theorem transport_zero
    {F : Type*} [Field F]
    {V V' : WeierstrassCurve F} (equal : V = V') :
    ((congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
      equal) ▸ (0 : V.toAffine.Point)) =
      (0 : V'.toAffine.Point) := by
  cases equal
  rfl

theorem transport_some
    {F : Type*} [Field F]
    {V V' : WeierstrassCurve F} (equal : V = V')
    (x y : F) (nonsingular : V.toAffine.Nonsingular x y) :
    ((congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
      equal) ▸ (Point.some x y nonsingular)) =
      Point.some x y (equal ▸ nonsingular) := by
  cases equal
  rfl

theorem point_change_mul
    {F : Type*} [Field F] [DecidableEq F]
    (W : WeierstrassCurve F)
    (C D : WeierstrassCurve.VariableChange F)
    (P : (C • (D • W)).toAffine.Point) :
    Point.addEquivVariableChange W (C * D)
      ((congrArg (fun V : WeierstrassCurve F => V.toAffine.Point)
        (mul_smul C D W).symm) ▸ P) =
      Point.addEquivVariableChange W D
        (Point.addEquivVariableChange (D • W) C P) := by
  cases P with
  | zero =>
      have zeroCast := transport_zero (mul_smul C D W).symm
      simp only [← Point.zero_def] at zeroCast ⊢
      rw [zeroCast]
      simp
  | some x y nonsingular =>
      have someCast := transport_some (mul_smul C D W).symm
        x y nonsingular
      rw [someCast]
      simp only [Point.coe_addEquivVariableChange,
        Point.equivVariableChange_some]
      simp [WeierstrassCurve.VariableChange.mul_def]
      constructor <;> ring

end Cryptopals.SEAThreePointComposition
