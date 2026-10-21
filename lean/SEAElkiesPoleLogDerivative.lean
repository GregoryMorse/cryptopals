import Mathlib.RingTheory.Derivation.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! Algebraic pole removal for the Vélu logarithmic derivative. When
`H=z^(2d)K` is the pole-cleared cyclic kernel, differentiating its
quotient isolates the universal `2d/z²` term. This theorem is valid in
finite characteristic; it does not assume existence of a logarithm. -/
namespace Cryptopals.SEAElkiesPoleLogDerivative

theorem pole_cleared_first_log_derivative
    {k F : Type*} [Field k] [Field F] [Algebra k F]
    (D : Derivation k F F) (z K H : F) (m : ℕ)
    (zNonzero : z ≠ 0) (kernelNonzero : K ≠ 0)
    (parameter : D z = 1) (cleared : H = z ^ m * K) :
    D K / K = D H / H - (m : F) / z := by
  have powerNonzero : z ^ m ≠ 0 := pow_ne_zero _ zNonzero
  have HNonzero : H ≠ 0 := by rw [cleared]; exact mul_ne_zero powerNonzero kernelNonzero
  have derivativePower : D (z ^ m) = (m : F) * z ^ (m - 1) := by
    rw [D.leibniz_pow, parameter]
    simp only [smul_eq_mul, mul_one]
    rw [← Nat.cast_smul_eq_nsmul F]
    simp only [smul_eq_mul]
  rw [cleared, D.leibniz, derivativePower]
  simp only [smul_eq_mul]
  field_simp [zNonzero, kernelNonzero, powerNonzero]
  cases m with
  | zero => simp
  | succ n =>
      simp only [Nat.cast_add, Nat.cast_one, Nat.add_sub_cancel_right]
      ring

theorem pole_cleared_second_log_derivative
    {k F : Type*} [Field k] [Field F] [Algebra k F]
    (D : Derivation k F F) (z K H : F) (m : ℕ)
    (zNonzero : z ≠ 0) (kernelNonzero : K ≠ 0)
    (parameter : D z = 1) (cleared : H = z ^ m * K) :
    D (D K / K) = D (D H / H) + (m : F) / z ^ 2 := by
  have first := pole_cleared_first_log_derivative D z K H m
    zNonzero kernelNonzero parameter cleared
  have derivativeM : D (m : F) = 0 := by
    exact D.map_natCast m
  have quotient : D ((m : F) / z) = -(m : F) / z ^ 2 := by
    rw [D.leibniz_div]
    simp only [derivativeM, parameter, mul_one, smul_eq_mul]
    field_simp [zNonzero]
    ring
  rw [first, D.map_sub, quotient]
  ring

end Cryptopals.SEAElkiesPoleLogDerivative
