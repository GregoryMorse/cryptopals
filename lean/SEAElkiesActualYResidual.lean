import SEAElkiesActualFunctionFieldLift
import SEAElkiesLaurentDerivation
import Mathlib.Tactic

set_option autoImplicit false

/-! The y-derivative error is forced by the x-derivative error because the
actual source coordinates satisfy the short Weierstrass equation. -/
namespace Cryptopals.SEAElkiesActualYResidual

open QuadraticTwistCount SEAElkiesActualFunctionFieldLift
open SEAElkiesLaurentDerivative SEAElkiesLaurentDerivation

theorem short_curve_derivative_residual_relation
    {F : Type*} [Field F] (a b : F) (X Y : LaurentSeries F)
    (curve : Y ^ 2 = X ^ 3 + HahnSeries.C a * X + HahnSeries.C b) :
    let D := LaurentSeries.derivative F
    2 * Y * (D Y - (3 * X ^ 2 + HahnSeries.C a)) =
      (3 * X ^ 2 + HahnSeries.C a) * (D X - 2 * Y) := by
  dsimp only
  have ha : LaurentSeries.derivative F (HahnSeries.C a) = 0 := by
    rw [show (HahnSeries.C a : LaurentSeries F) =
      ((PowerSeries.C a : PowerSeries F) : LaurentSeries F) by
        simp only [PowerSeries.coe_C]]
    rw [derivative_coe_power_series]
    simp
  have hb : LaurentSeries.derivative F (HahnSeries.C b) = 0 := by
    rw [show (HahnSeries.C b : LaurentSeries F) =
      ((PowerSeries.C b : PowerSeries F) : LaurentSeries F) by
        simp only [PowerSeries.coe_C]]
    rw [derivative_coe_power_series]
    simp
  have hd := congrArg (LaurentSeries.derivative F) curve
  simp only [map_add, derivative_mul, ha, hb, zero_mul,
    zero_add, add_zero] at hd
  have hy : LaurentSeries.derivative F (Y ^ 2) =
      2 * Y * LaurentSeries.derivative F Y := by
    rw [show Y ^ 2 = Y * Y by ring, derivative_mul]
    ring
  have hx : LaurentSeries.derivative F (X ^ 3) =
      3 * X ^ 2 * LaurentSeries.derivative F X := by
    rw [show X ^ 3 = (X * X) * X by ring,
      derivative_mul, derivative_mul]
    ring
  rw [hy, hx] at hd
  linear_combination hd

theorem actual_source_y_residual_relation
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) :
    let X := sourceX p d a b
    let Y := sourceY p d a b
    let D := LaurentSeries.derivative (ZMod p)
    2 * Y * (D Y - (3 * X ^ 2 + HahnSeries.C a)) =
      (3 * X ^ 2 + HahnSeries.C a) * (D X - 2 * Y) := by
  dsimp only
  have curve : (sourceY p d a b) ^ 2 =
      (sourceX p d a b) ^ 3 + HahnSeries.C a * sourceX p d a b +
        HahnSeries.C b := by
    simpa only [sourceX, sourceY] using
      (SEAElkiesActualZCurve.actual_z_coordinates_on_curve p d a b)
  exact short_curve_derivative_residual_relation a b
    (sourceX p d a b) (sourceY p d a b) curve

theorem actual_source_y_ne_zero
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) :
    sourceY p d a b ≠ 0 := by
  intro hy
  let P : Polynomial (ZMod p) :=
    Polynomial.X ^ 3 + Polynomial.C a * Polynomial.X + Polynomial.C b
  have hP : P ≠ 0 := by
    intro hp
    have hc := congrArg (fun Q : Polynomial (ZMod p) => Q.coeff 3) hp
    simp [P] at hc
  have curve : (sourceY p d a b) ^ 2 =
      (sourceX p d a b) ^ 3 + HahnSeries.C a * sourceX p d a b +
        HahnSeries.C b := by
    simpa only [sourceX, sourceY] using
      (SEAElkiesActualZCurve.actual_z_coordinates_on_curve p d a b)
  have hEval : Polynomial.aeval (sourceX p d a b) P = 0 := by
    simp only [P, map_add, map_mul, map_pow, Polynomial.aeval_X,
      Polynomial.aeval_C, LaurentSeries.algebraMap_apply]
    change (sourceX p d a b) ^ 3 +
      HahnSeries.C a * sourceX p d a b + HahnSeries.C b = 0
    rw [← curve, hy]
    simp
  exact hP ((transcendental_iff.mp
    (source_x_transcendental p d characteristic a b)) P hEval)

end Cryptopals.SEAElkiesActualYResidual
