import SEAElkiesLaurentDerivation
import Mathlib.Algebra.Polynomial.Derivative
import Mathlib.Tactic

set_option autoImplicit false

/-! Chain rule for an arbitrary base-field polynomial evaluated in the
Laurent completion. This will transport the finite source differential
through the genuine cyclic-kernel polynomial. -/
namespace Cryptopals.SEAElkiesLaurentPolynomialChain

open SEAElkiesLaurentDerivation

theorem derivative_constant
    {F : Type*} [Field F] (a : F) :
    LaurentSeries.derivative F (algebraMap F (LaurentSeries F) a) = 0 := by
  rw [LaurentSeries.algebraMap_apply, ← PowerSeries.coe_C,
    SEAElkiesLaurentDerivative.derivative_coe_power_series]
  simp

theorem derivative_aeval
    {F : Type*} [Field F] (P : Polynomial F)
    (x : LaurentSeries F) :
    LaurentSeries.derivative F (Polynomial.aeval x P) =
      Polynomial.aeval x P.derivative * LaurentSeries.derivative F x := by
  induction P using Polynomial.induction_on with
  | C a =>
      simpa only [Polynomial.aeval_C, Polynomial.derivative_C,
        map_zero, zero_mul] using derivative_constant a
  | add P Q hP hQ =>
      simp only [map_add, hP, hQ]
      ring
  | monomial n a ih =>
      have hpoly : Polynomial.C a * Polynomial.X ^ (n + 1) =
          (Polynomial.C a * Polynomial.X ^ n) * Polynomial.X := by
        rw [pow_succ]
        ring
      simp only [hpoly]
      conv_rhs => rw [Polynomial.derivative_mul]
      rw [Polynomial.aeval_mul, Polynomial.aeval_X]
      rw [SEAElkiesLaurentDerivation.derivative_mul, ih]
      simp only [map_add, map_mul, Polynomial.derivative_X,
        Polynomial.aeval_X, mul_one]
      ring

end Cryptopals.SEAElkiesLaurentPolynomialChain
