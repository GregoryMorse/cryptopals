import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
import Mathlib.SetTheory.Cardinal.NatCard

/-! The point at infinity contributes exactly one to the affine solution
    count.  This identifies Mathlib's elliptic point-group cardinality with
    the quantity controlled by a finite-field point-count theorem. -/
namespace Cryptopals.CurvePointCount

theorem card_eq_affine_card_add_one
    {F : Type*} [Field F] [Finite F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic] :
    Nat.card W.Point =
      Nat.card {xy : F × F // W.Equation xy.1 xy.2} + 1 := by
  classical
  have : Finite {xy : F × F // W.Equation xy.1 xy.2} := inferInstance
  calc
    Nat.card W.Point =
        Nat.card (WithZero {xy : F × F // W.Equation xy.1 xy.2}) :=
      Nat.card_congr W.pointEquiv
    _ = Nat.card (Option {xy : F × F // W.Equation xy.1 xy.2}) := rfl
    _ = Nat.card {xy : F × F // W.Equation xy.1 xy.2} + 1 := Finite.card_option

end Cryptopals.CurvePointCount
