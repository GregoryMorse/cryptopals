import SEAElkiesDerivativePrefix

set_option autoImplicit false

/-! Interpret the host's `t=z²` coefficient stream as an actual even
power series in `z`. This verifies that the weighted operator in the
finite-field recovery theorem is the ordinary second derivative in the
invariant parameter, without invoking a characteristic-zero logarithm. -/
namespace Cryptopals.SEAElkiesEvenParameter

open SEAElkiesDerivativePrefix

noncomputable def evenSubstitution
    {F : Type*} [Field F] (Q : PowerSeries F) : PowerSeries F :=
  PowerSeries.mk fun n =>
    if n % 2 = 0 then PowerSeries.coeff (n / 2) Q else 0

theorem even_substitution_coefficient
    {F : Type*} [Field F] (Q : PowerSeries F) (n : ℕ) :
    PowerSeries.coeff n (evenSubstitution Q) =
      if n % 2 = 0 then PowerSeries.coeff (n / 2) Q else 0 := by
  simp [evenSubstitution]

/-- The parity-defined series really is formal substitution `Q(z²)`;
the coefficient definition merely makes the subsequent derivative audit
transparent. -/
theorem even_substitution_eq_subst
    {F : Type*} [Field F] (Q : PowerSeries F) :
    evenSubstitution Q =
      PowerSeries.subst (PowerSeries.X ^ 2) Q := by
  ext n
  rw [even_substitution_coefficient,
    PowerSeries.coeff_subst_X_pow (by decide : 2 ≠ 0)]
  simp only [Nat.dvd_iff_mod_eq_zero]
  simp

noncomputable def oddLogDerivative
    {F : Type*} [Field F] (Q : PowerSeries F) : PowerSeries F :=
  PowerSeries.C (2 : F) * PowerSeries.X * evenSubstitution Q

theorem odd_log_derivative_coefficient
    {F : Type*} [Field F] (Q : PowerSeries F) (n : ℕ) :
    PowerSeries.coeff (n + 1) (oddLogDerivative Q) =
      (2 : F) * PowerSeries.coeff n (evenSubstitution Q) := by
  unfold oddLogDerivative
  rw [mul_assoc, PowerSeries.coeff_C_mul]
  have shift := PowerSeries.coeff_X_pow_mul' (evenSubstitution Q) 1 (n + 1)
  simp only [pow_one, Nat.reduceLeDiff, ite_true] at shift
  simpa only [show n + 1 - 1 = n by omega] using
    congrArg (fun x : F => (2 : F) * x) shift

theorem derivative_odd_log_derivative
    {F : Type*} [Field F] (Q : PowerSeries F) :
    PowerSeries.derivative (oddLogDerivative Q) =
      PowerSeries.C (2 : F) * evenSubstitution (evenSecondLogOperator Q) := by
  ext n
  rw [PowerSeries.coeff_derivative,
    odd_log_derivative_coefficient,
    PowerSeries.coeff_C_mul,
    even_substitution_coefficient,
    even_substitution_coefficient]
  by_cases even : n % 2 = 0
  · simp only [even, ite_true, even_second_log_coefficient]
    have nEq : n = 2 * (n / 2) := by omega
    rw [nEq]
    have div2 : (2 * (n / 2)) / 2 = n / 2 := by omega
    simp only [div2]
    push_cast
    ring
  · simp [even]

end Cryptopals.SEAElkiesEvenParameter
