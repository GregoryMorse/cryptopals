import SEAElkiesVeluPair
import Mathlib.Tactic

set_option autoImplicit false

/-! Exact error accounting when a truncated source parameter replaces the
invariant differential in the cyclic Vélu rational expression. -/
namespace Cryptopals.SEAElkiesVeluDerivativeResidual

theorem rational_pair_derivative_residual
    {F : Type*} [Field F]
    (a b X Y u DX DY : F)
    (curve : Y ^ 2 = X ^ 3 + a * X + b)
    (distinct : X ≠ u) :
    2 * DY / (X - u) - 2 * Y * DX / (X - u) ^ 2 =
      (6 * X ^ 2 + 2 * a) / (X - u) -
        4 * (X ^ 3 + a * X + b) / (X - u) ^ 2 +
      (2 * (DY - (3 * X ^ 2 + a)) / (X - u) -
        2 * Y * (DX - 2 * Y) / (X - u) ^ 2) := by
  have hsub : X - u ≠ 0 := sub_ne_zero.mpr distinct
  field_simp
  linear_combination -4 * curve

theorem rational_pair_derivation_residual
    {K F : Type*} [Field K] [Field F] [Algebra K F]
    (D : Derivation K F F) (a b X Y u : F)
    (constant : D u = 0)
    (curve : Y ^ 2 = X ^ 3 + a * X + b)
    (distinct : X ≠ u) :
    D (2 * Y / (X - u)) =
      (6 * X ^ 2 + 2 * a) / (X - u) -
        4 * (X ^ 3 + a * X + b) / (X - u) ^ 2 +
      (2 * (D Y - (3 * X ^ 2 + a)) / (X - u) -
        2 * Y * (D X - 2 * Y) / (X - u) ^ 2) := by
  have hsub : X - u ≠ 0 := sub_ne_zero.mpr distinct
  have htwo : D (2 : F) = 0 := by
    simpa only [map_ofNat] using D.map_algebraMap (2 : K)
  rw [D.leibniz_div]
  simp only [D.leibniz, D.map_sub, constant, sub_zero, htwo,
    smul_eq_mul]
  convert rational_pair_derivative_residual
    a b X Y u (D X) (D Y) curve distinct using 1
  field_simp
  ring

theorem rational_kernel_derivation_residual
    {K F : Type*} [Field K] [Field F] [Algebra K F]
    (D : Derivation K F F) (a b X Y : F)
    (d : ℕ) (u : Fin d → F)
    (constant : ∀ i, D (u i) = 0)
    (curve : Y ^ 2 = X ^ 3 + a * X + b)
    (distinct : ∀ i, X ≠ u i) :
    D (∑ i : Fin d, 2 * Y / (X - u i)) =
      (∑ i : Fin d,
        ((6 * X ^ 2 + 2 * a) / (X - u i) -
          4 * (X ^ 3 + a * X + b) / (X - u i) ^ 2)) +
      ∑ i : Fin d,
        (2 * (D Y - (3 * X ^ 2 + a)) / (X - u i) -
          2 * Y * (D X - 2 * Y) / (X - u i) ^ 2) := by
  rw [map_sum]
  simp_rw [rational_pair_derivation_residual D a b X Y (u _) (constant _)
    curve (distinct _)]
  exact Finset.sum_add_distrib

end Cryptopals.SEAElkiesVeluDerivativeResidual
