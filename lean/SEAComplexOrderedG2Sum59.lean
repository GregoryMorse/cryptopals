import SEAComplexPeriodPair
import Mathlib.NumberTheory.ModularForms.EisensteinSeries.E2.Transform

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Horizontal inverse-square sums and the genuinely summable outer G2
rows. The two-dimensional inverse-square lattice series is not rearranged.
These rows are the ordered sums needed for the kernel coordinate sum. -/
namespace Cryptopals.SEAComplexOrderedG2Sum59

open Complex UpperHalfPlane EisensteinSeries Filter SummationFilter
open scoped Topology

noncomputable def horizontal (v : ℂ) : ℂ := ∑' n : ℤ, 1 / (v + n) ^ 2

theorem horizontal_summable (v : ℂ) :
    Summable (fun n : ℤ => 1 / (v + n) ^ 2) := by
  have majorant : Summable (fun n : ℤ => 1 / |(n : ℝ) + v.re| ^ 2) := by
    simpa only [Real.rpow_two] using
      (Real.summable_one_div_int_add_rpow v.re 2).mpr (by norm_num)
  have finiteZeros : Set.Finite {n : ℤ | (n : ℝ) + v.re = 0} := by
    apply Set.Subsingleton.finite
    intro m hm n hn
    change (m : ℝ) + v.re = 0 at hm
    change (n : ℝ) + v.re = 0 at hn
    exact_mod_cast (show (m : ℝ) = n by linarith)
  apply majorant.of_norm_bounded_eventually
  filter_upwards [finiteZeros.compl_mem_cofinite] with n hn
  have nonzero : (n : ℝ) + v.re ≠ 0 := hn
  have bound : |(n : ℝ) + v.re| ≤ ‖v + (n : ℂ)‖ := by
    simpa only [Complex.add_re, Complex.intCast_re, add_comm] using
      Complex.abs_re_le_norm (v + (n : ℂ))
  simp only [norm_div, norm_one, norm_pow]
  apply one_div_le_one_div_of_le (sq_pos_of_ne_zero (abs_ne_zero.mpr nonzero))
  exact pow_le_pow_left₀ (abs_nonneg _) bound 2

theorem horizontal_int_shift (v : ℂ) (k : ℤ) : horizontal (v + k) = horizontal v := by
  have reindex := (Equiv.addLeft k).tsum_eq (fun n : ℤ => 1 / (v + n) ^ 2)
  unfold horizontal
  convert reindex using 1
  congr 1
  funext n
  simp only [Equiv.coe_addLeft, Int.cast_add]
  ring

theorem horizontal_neg (v : ℂ) : horizontal (-v) = horizontal v := by
  have reindex := (Equiv.neg ℤ).tsum_eq (fun n : ℤ => 1 / (v + n) ^ 2)
  unfold horizontal
  convert reindex using 1
  congr 1
  funext n
  simp only [Equiv.neg_apply, Int.cast_neg]
  ring

theorem e2_row_eq_horizontal (z : UpperHalfPlane) (m : ℤ) :
    e2Summand m z = horizontal ((m : ℂ) * z) := by
  simp only [e2Summand, eisSummand, horizontal, Matrix.cons_val_zero,
    Matrix.cons_val_one, Matrix.cons_val_fin_one, zpow_neg, zpow_ofNat, one_div]

theorem positive_row_fourier (z : UpperHalfPlane) (k : ℕ+) :
    e2Summand (k : ℤ) z = -4 * (Real.pi : ℂ) ^ 2 *
      ∑' n : ℕ+, (n : ℂ) * Complex.exp (2 * Real.pi * Complex.I * z) ^ (k * n : ℕ) := by
  let u : UpperHalfPlane := ⟨(k : ℂ) * z, by
    simpa using mul_pos (show (0 : ℝ) < k by exact_mod_cast k.property) z.coe_im_pos⟩
  have value := qExpansion_identity_pnat (k := 1) (by decide) u
  have exponential : Complex.exp (2 * Real.pi * Complex.I * (u : ℂ)) =
      Complex.exp (2 * Real.pi * Complex.I * z) ^ (k : ℕ) := by
    rw [← Complex.exp_nat_mul]
    congr 1
    dsimp only [u]
    ring
  rw [e2_row_eq_horizontal]
  change horizontal (u : ℂ) = _
  unfold horizontal
  rw [value, exponential]
  simp only [Nat.reduceAdd, Nat.factorial_one, pow_one, ← pow_mul]
  congr 1
  ring_nf
  simp only [Complex.I_sq, mul_neg, mul_one]
  ring

theorem e2_rows_summable (z : UpperHalfPlane) : Summable (fun m : ℤ => e2Summand m z) := by
  have positives : Summable (fun k : ℕ+ => e2Summand (k : ℤ) z) := by
    have series := (summable_prod_mul_pow 1 (norm_exp_two_pi_I_lt_one z)).prod
    apply (series.mul_left (-4 * (Real.pi : ℂ) ^ 2)).congr
    intro k
    simpa only [pow_one] using (positive_row_fourier z k).symm
  have natural : Summable (fun n : ℕ => e2Summand (n : ℤ) z) :=
    summable_pnat_iff_summable_nat.mp positives
  apply summable_int_iff_summable_nat_and_neg.mpr
  refine ⟨natural, natural.congr ?_⟩
  intro n
  exact (e2Summand_even z (n : ℤ)).symm

theorem G2_eq_ordered_tsum (z : UpperHalfPlane) :
    G2 z = ∑' m : ℤ, horizontal ((m : ℂ) * z) := by
  have absolute := (e2_rows_summable z).hasSum
  have ordered : HasSum (fun m : ℤ => e2Summand m z)
      (∑' m : ℤ, e2Summand m z) (symmetricIcc ℤ) :=
    absolute.mono_left (symmetricIcc ℤ).le_atTop
  rw [G2, ordered.tsum_eq]
  exact tsum_congr (fun m => e2_row_eq_horizontal z m)

theorem G2_eq_normalized_E2 (z : UpperHalfPlane) :
    G2 z = ((Real.pi : ℂ) ^ 2 / 3) * E2 z := by
  simp only [E2, Pi.smul_apply, smul_eq_mul, riemannZeta_two]
  have piNonzero : (Real.pi : ℂ) ≠ 0 := by exact_mod_cast Real.pi_ne_zero
  field_simp [piNonzero]
  ring

end Cryptopals.SEAComplexOrderedG2Sum59
