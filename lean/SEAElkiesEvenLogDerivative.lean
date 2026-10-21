import SEAElkiesEvenParameter
import Mathlib.RingTheory.PowerSeries.Inverse

set_option autoImplicit false

/-! A genuine logarithmic-derivative identity for the even substitution.
The normalized cyclic kernel series is a unit, so its formal quotient is
defined in every characteristic. This uses differentiation and inversion,
not a characteristic-zero formal logarithm. -/
namespace Cryptopals.SEAElkiesEvenLogDerivative

open SEAElkiesEvenParameter

theorem even_log_derivative_identity
    {F : Type*} [Field F]
    (H : PowerSeries F) (constant : PowerSeries.constantCoeff H ≠ 0) :
    PowerSeries.derivative (evenSubstitution H) =
      oddLogDerivative (PowerSeries.derivative H * H⁻¹) *
        evenSubstitution H := by
  let S : PowerSeries F := PowerSeries.X ^ 2
  have hs : PowerSeries.HasSubst S :=
    PowerSeries.HasSubst.X_pow (by decide : 2 ≠ 0)
  have first : PowerSeries.derivative H * H⁻¹ * H =
      PowerSeries.derivative H := by
    rw [mul_assoc, PowerSeries.inv_mul_cancel H constant, mul_one]
  have transport := congrArg (PowerSeries.subst S) first
  rw [PowerSeries.subst_mul hs, PowerSeries.subst_mul hs] at transport
  rw [even_substitution_eq_subst,
    PowerSeries.derivative_subst hs]
  have derivativeS : PowerSeries.derivative S =
      PowerSeries.C (2 : F) * PowerSeries.X := by
    dsimp [S]
    rw [PowerSeries.derivative_pow, PowerSeries.derivative_X]
    simp only [Nat.reduceSub, pow_one, Nat.cast_ofNat, map_ofNat, mul_one]
  rw [derivativeS]
  unfold oddLogDerivative
  rw [even_substitution_eq_subst]
  calc
    PowerSeries.subst S (PowerSeries.derivative H) *
        (PowerSeries.C (2 : F) * PowerSeries.X) =
      (PowerSeries.subst S (PowerSeries.derivative H * H⁻¹) *
        PowerSeries.subst S H) *
          (PowerSeries.C (2 : F) * PowerSeries.X) := by
          rw [PowerSeries.subst_mul hs]
          calc
            _ = (PowerSeries.subst S (PowerSeries.derivative H) *
                PowerSeries.subst S H⁻¹ * PowerSeries.subst S H) *
                (PowerSeries.C (2 : F) * PowerSeries.X) :=
              congrArg (fun T : PowerSeries F => T *
                (PowerSeries.C (2 : F) * PowerSeries.X)) transport.symm
            _ = _ := by ring
    _ = (PowerSeries.C (2 : F) * PowerSeries.X *
        PowerSeries.subst S (PowerSeries.derivative H * H⁻¹)) *
          PowerSeries.subst S H := by ring

theorem even_log_derivative_of_first_order
    {F : Type*} [Field F]
    (H Q : PowerSeries F) (constant : PowerSeries.constantCoeff H ≠ 0)
    (first : PowerSeries.derivative H = Q * H) :
    PowerSeries.derivative (evenSubstitution H) =
      oddLogDerivative Q * evenSubstitution H := by
  have hQ : Q = PowerSeries.derivative H * H⁻¹ := by
    rw [first, mul_assoc, PowerSeries.mul_inv_cancel H constant, mul_one]
  rw [hQ]
  exact even_log_derivative_identity H constant

end Cryptopals.SEAElkiesEvenLogDerivative
