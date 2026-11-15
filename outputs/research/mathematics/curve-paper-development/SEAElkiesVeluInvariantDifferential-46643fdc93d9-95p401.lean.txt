import Mathlib.RingTheory.Derivation.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! A rational differential identity for one normalized Vélu pair.
The geometric whole-kernel specialization is kept in a separate module
to avoid loading its large function-field proof graph for this algebra. -/
namespace Cryptopals.SEAElkiesVeluInvariantDifferential

theorem rational_pair_differential_core
    {K F : Type*} [Field K] [Field F] [Algebra K F]
    (D : Derivation K F F) (t Y A B : F)
    (constantA : D A = 0) (constantB : D B = 0)
    (first : D t = 2 * Y) (distinct : t ≠ 0) :
    D (A / t + B / t ^ 2) =
      -(2 * Y * A) / t ^ 2 -
        (4 * Y * B) / t ^ 3 := by
  have hd2 : D (t ^ 2) = 2 * t * (2 * Y) := by
    rw [D.leibniz_pow, first]
    simp only [smul_eq_mul]
    ring
  rw [map_add, D.leibniz_div, D.leibniz_div,
    constantA, constantB, first, hd2]
  simp only [smul_eq_mul, mul_zero, zero_sub]
  field_simp [distinct]
  ring

theorem rational_pair_differential
    {K F : Type*} [Field K] [Field F] [Algebra K F]
    (D : Derivation K F F) (X Y u A B : F)
    (constantU : D u = 0)
    (constantA : D A = 0) (constantB : D B = 0)
    (first : D X = 2 * Y) (distinct : X ≠ u) :
    D (A / (X - u) + B / (X - u) ^ 2) =
      -(2 * Y * A) / (X - u) ^ 2 -
        (4 * Y * B) / (X - u) ^ 3 := by
  have hd : D (X - u) = 2 * Y := by
    rw [D.map_sub, constantU, sub_zero, first]
  exact rational_pair_differential_core D (X - u) Y A B
    constantA constantB hd (sub_ne_zero.mpr distinct)

theorem paired_coefficients_constant
    {K F : Type*} [Field K] [Field F] [Algebra K F]
    (D : Derivation K F F) (a b u : K) :
    D (2 * (3 * (algebraMap K F u) ^ 2 + algebraMap K F a)) = 0 ∧
      D (4 * ((algebraMap K F u) ^ 3 +
        algebraMap K F a * algebraMap K F u + algebraMap K F b)) = 0 := by
  have h2 : D (2 : F) = 0 := by
    simpa only [map_ofNat] using D.map_algebraMap (2 : K)
  have h3 : D (3 : F) = 0 := by
    simpa only [map_ofNat] using D.map_algebraMap (3 : K)
  have h4 : D (4 : F) = 0 := by
    simpa only [map_ofNat] using D.map_algebraMap (4 : K)
  constructor
  · simp [D.leibniz, D.leibniz_pow, D.map_algebraMap,
      h2, h3]
  · simp [D.leibniz, D.leibniz_pow, D.map_algebraMap,
      h4]

end Cryptopals.SEAElkiesVeluInvariantDifferential
