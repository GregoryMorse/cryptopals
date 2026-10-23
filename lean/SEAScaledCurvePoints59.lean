import SEAEtaCanonicalModel59
import SEAElkiesCyclicKernel
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.VariableChange

set_option autoImplicit false

/-! A genuine group isomorphism for short-curve scaling. The map sends
`(x,y)` to `(u²x,u³y)`, so it transports torsion order and every half-kernel
point, rather than merely proving the scaled equation. -/
namespace Cryptopals.SEAScaledCurvePoints59

open QuadraticTwistCount SEAElkiesCyclicKernel
open WeierstrassCurve WeierstrassCurve.Affine

variable {F : Type*} [Field F]

def scaleChange (u : Fˣ) : VariableChange F := ⟨u⁻¹, 0, 0, 0⟩

theorem scale_change_curve (a b : F) (u : Fˣ) :
    scaleChange u • shortCurve a b =
      shortCurve ((u : F) ^ 4 * a) ((u : F) ^ 6 * b) := by
  ext <;> simp [scaleChange, variableChange_def, shortCurve]

theorem scaled_is_elliptic (a b : F) [(shortCurve a b).IsElliptic] (u : Fˣ) :
    (shortCurve ((u : F) ^ 4 * a) ((u : F) ^ 6 * b)).IsElliptic := by
  rw [← scale_change_curve]
  infer_instance

variable [DecidableEq F]

theorem cast_point_x {W V : WeierstrassCurve F} (same : W = V)
    (P : W.toAffine.Point) :
    Point.xCoord (AddEquiv.cast (M := fun C : WeierstrassCurve F => C.toAffine.Point) same P) =
      Point.xCoord P := by
  cases same
  rfl

theorem cast_point_y {W V : WeierstrassCurve F} (same : W = V)
    (P : W.toAffine.Point) :
    Point.yCoord (AddEquiv.cast (M := fun C : WeierstrassCurve F => C.toAffine.Point) same P) =
      Point.yCoord P := by
  cases same
  rfl

def pointScale (a b : F) (u : Fˣ) :
    (shortCurve a b).Point ≃+
      (shortCurve ((u : F) ^ 4 * a) ((u : F) ^ 6 * b)).Point :=
  (Point.addEquivVariableChange (shortCurve a b) (scaleChange u)).symm.trans
    (AddEquiv.cast (M := fun W : WeierstrassCurve F => W.toAffine.Point)
      (scale_change_curve a b u))

theorem point_scale_x (a b : F) (u : Fˣ) (P : (shortCurve a b).Point) :
    Point.xCoord (pointScale a b u P) = (u : F) ^ 2 * Point.xCoord P := by
  rw [pointScale, AddEquiv.trans_apply, cast_point_x]
  cases P with
  | zero =>
      change Point.xCoord ((Point.addEquivVariableChange _ _).symm 0) = _
      rw [map_zero, Point.xCoord_zero]
      change (0 : F) = (u : F) ^ 2 * 0
      ring
  | some x y h =>
      change Point.xCoord ((Point.equivVariableChange
        (shortCurve a b) (scaleChange u)).symm (.some x y h)) = _
      rw [Point.equivVariableChange_symm_some, Point.xCoord_some]
      simp [scaleChange, VariableChange.inv_def]

theorem point_scale_y (a b : F) (u : Fˣ) (P : (shortCurve a b).Point) :
    Point.yCoord (pointScale a b u P) = (u : F) ^ 3 * Point.yCoord P := by
  rw [pointScale, AddEquiv.trans_apply, cast_point_y]
  cases P with
  | zero =>
      change Point.yCoord ((Point.addEquivVariableChange _ _).symm 0) = _
      rw [map_zero, Point.yCoord_zero]
      change (0 : F) = (u : F) ^ 3 * 0
      ring
  | some x y h =>
      change Point.yCoord ((Point.equivVariableChange
        (shortCurve a b) (scaleChange u)).symm (.some x y h)) = _
      rw [Point.equivVariableChange_symm_some, Point.yCoord_some]
      simp [scaleChange, VariableChange.inv_def]

theorem point_scale_nsmul (a b : F) (u : Fˣ) (n : Nat)
    (P : (shortCurve a b).Point) :
    pointScale a b u (n • P) = n • pointScale a b u P :=
  map_nsmul (pointScale a b u) n P

theorem point_scale_order (a b : F) (u : Fˣ) (P : (shortCurve a b).Point) :
    addOrderOf (pointScale a b u P) = addOrderOf P :=
  (pointScale a b u).addOrderOf_eq P

theorem point_scale_half (a b : F) (u : Fˣ) (P : (shortCurve a b).Point)
    (d : Nat) (i : Fin d) :
    halfPoint (pointScale a b u P) d i = pointScale a b u (halfPoint P d i) :=
  (map_nsmul (pointScale a b u) (i.val + 1) P).symm

theorem point_scale_half_x (a b : F) (u : Fˣ) (P : (shortCurve a b).Point)
    (d : Nat) (i : Fin d) :
    Point.xCoord (halfPoint (pointScale a b u P) d i) =
      (u : F) ^ 2 * Point.xCoord (halfPoint P d i) := by
  rw [point_scale_half, point_scale_x]

theorem point_scale_half_x_sum (a b : F) (u : Fˣ) (P : (shortCurve a b).Point)
    (d : Nat) :
    (∑ i : Fin d, Point.xCoord (halfPoint (pointScale a b u P) d i)) =
      (u : F) ^ 2 * ∑ i : Fin d, Point.xCoord (halfPoint P d i) := by
  simp only [point_scale_half_x, Finset.mul_sum]

theorem point_scale_half_x_power_sum (a b : F) (u : Fˣ)
    (P : (shortCurve a b).Point) (d power : Nat) :
    (∑ i : Fin d, Point.xCoord (halfPoint (pointScale a b u P) d i) ^ power) =
      (u : F) ^ (2 * power) * ∑ i : Fin d, Point.xCoord (halfPoint P d i) ^ power := by
  simp only [point_scale_half_x, mul_pow, ← pow_mul, Finset.mul_sum]

end Cryptopals.SEAScaledCurvePoints59
