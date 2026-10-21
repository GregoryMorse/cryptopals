import Mathlib.Analysis.Real.Sqrt
import Mathlib.Data.Fin.Init
import Mathlib.Algebra.BigOperators.Field
import Mathlib.Algebra.BigOperators.Ring.Finset

/-! Exact separation criterion for a byte distribution and all its XOR
    shifts. This is a distributional theorem, not a claim that uniform-key
    RC4 satisfies the criterion. -/
namespace Cryptopals.RC4Affinity

abbrev Byte := Fin 256

def xorEquiv (delta : Byte) : Byte ≃ Byte where
  toFun value := value ^^^ delta
  invFun value := value ^^^ delta
  left_inv value := by
    simp [Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self]
  right_inv value := by
    simp [Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self]

theorem sum_shift (p : Byte → ℝ) (delta : Byte) :
    (∑ value : Byte, p (value ^^^ delta)) = ∑ value : Byte, p value := by
  exact Equiv.sum_comp (xorEquiv delta) p

noncomputable def affinity (p : Byte → ℝ) (delta : Byte) : ℝ :=
  ∑ value : Byte, Real.sqrt (p value * p (value ^^^ delta))

private theorem sqrt_mul_le_half_add {x y : ℝ}
    (hx : 0 ≤ x) (hy : 0 ≤ y) :
    Real.sqrt (x * y) ≤ (x + y) / 2 := by
  apply Real.sqrt_le_iff.mpr
  constructor
  · positivity
  · nlinarith [sq_nonneg (x - y)]

private theorem sqrt_mul_lt_half_add_of_ne {x y : ℝ}
    (hx : 0 ≤ x) (hy : 0 ≤ y) (different : x ≠ y) :
    Real.sqrt (x * y) < (x + y) / 2 := by
  apply (Real.sqrt_lt (mul_nonneg hx hy) (by positivity)).mpr
  have positive : 0 < (x - y) ^ 2 := sq_pos_of_ne_zero (sub_ne_zero.mpr different)
  nlinarith

theorem affinity_le_one (p : Byte → ℝ) (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1) (delta : Byte) :
    affinity p delta ≤ 1 := by
  calc
    affinity p delta ≤
        ∑ value : Byte, (p value + p (value ^^^ delta)) / 2 := by
      exact Finset.sum_le_sum (fun value _ =>
        sqrt_mul_le_half_add (nonnegative value) (nonnegative (value ^^^ delta)))
    _ = 1 := by
      rw [← Finset.sum_div, Finset.sum_add_distrib, sum_shift, normalized]
      norm_num

theorem affinity_eq_one_of_invariant (p : Byte → ℝ)
    (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1) (delta : Byte)
    (invariant : ∀ value, p (value ^^^ delta) = p value) :
    affinity p delta = 1 := by
  simp only [affinity, invariant, ← sq]
  simpa [Real.sqrt_sq_eq_abs, abs_of_nonneg, nonnegative] using normalized

theorem affinity_lt_one_of_asymmetric (p : Byte → ℝ)
    (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1) (delta : Byte)
    (value : Byte) (different : p value ≠ p (value ^^^ delta)) :
    affinity p delta < 1 := by
  have pointwise (index : Byte) :
      Real.sqrt (p index * p (index ^^^ delta)) ≤
        (p index + p (index ^^^ delta)) / 2 :=
    sqrt_mul_le_half_add (nonnegative index) (nonnegative (index ^^^ delta))
  have strict :
      (∑ index : Byte, Real.sqrt (p index * p (index ^^^ delta))) <
        ∑ index : Byte, (p index + p (index ^^^ delta)) / 2 := by
    exact Finset.sum_lt_sum (fun index _ => pointwise index)
      ⟨value, Finset.mem_univ _, sqrt_mul_lt_half_add_of_ne
        (nonnegative value) (nonnegative (value ^^^ delta)) different⟩
  apply lt_of_lt_of_eq strict
  rw [← Finset.sum_div, Finset.sum_add_distrib, sum_shift, normalized]
  norm_num

theorem affinity_lt_one_iff_asymmetric (p : Byte → ℝ)
    (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1) (delta : Byte) :
    affinity p delta < 1 ↔
      ∃ value, p value ≠ p (value ^^^ delta) := by
  constructor
  · intro strict
    by_contra no_difference
    push Not at no_difference
    have equal := affinity_eq_one_of_invariant p nonnegative normalized delta
      (fun value => (no_difference value).symm)
    exact (ne_of_lt strict) equal
  · rintro ⟨value, different⟩
    exact affinity_lt_one_of_asymmetric p nonnegative normalized delta value different

/-- Probability mass of a particular independent sample sequence. -/
def sampleWeight (p : Byte → ℝ) {n : Nat} (sample : Fin n → Byte) : ℝ :=
  ∏ i : Fin n, p (sample i)

theorem sample_weights_sum_one (p : Byte → ℝ)
    (normalized : (∑ value : Byte, p value) = 1) (n : Nat) :
    (∑ sample : Fin n → Byte, sampleWeight p sample) = 1 := by
  simp only [sampleWeight, ← Fintype.sum_pow, normalized, one_pow]

def wrongBeatsTrue (p : Byte → ℝ) (delta : Byte)
    {n : Nat} (sample : Fin n → Byte) : Prop :=
  sampleWeight p sample ≤
    sampleWeight (fun value => p (value ^^^ delta)) sample

noncomputable def badMass (p : Byte → ℝ) (delta : Byte) (n : Nat) : ℝ := by
  classical
  exact ∑ sample : Fin n → Byte,
    if wrongBeatsTrue p delta sample then sampleWeight p sample else 0

theorem bad_mass_le_affinity_pow (p : Byte → ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) (delta : Byte) (n : Nat) :
    badMass p delta n ≤ (affinity p delta) ^ n := by
  classical
  let cross : (Fin n → Byte) → ℝ := fun sample =>
    ∏ i : Fin n, Real.sqrt (p (sample i) * p (sample i ^^^ delta))
  have cross_eq_sqrt (sample : Fin n → Byte) :
      cross sample = Real.sqrt
        (sampleWeight p sample *
          sampleWeight (fun value => p (value ^^^ delta)) sample) := by
    unfold cross sampleWeight
    rw [← Finset.prod_mul_distrib]
    exact (Real.sqrt_prod Finset.univ (fun i _ =>
      mul_nonneg (nonnegative (sample i)) (nonnegative (sample i ^^^ delta)))).symm
  have weight_nonnegative (sample : Fin n → Byte) :
      0 ≤ sampleWeight p sample := by
    unfold sampleWeight
    exact Finset.prod_nonneg (fun i _ => nonnegative (sample i))
  calc
    badMass p delta n ≤ ∑ sample : Fin n → Byte, cross sample := by
      change (∑ sample : Fin n → Byte,
        if wrongBeatsTrue p delta sample then sampleWeight p sample else 0) ≤
        ∑ sample : Fin n → Byte, cross sample
      apply Finset.sum_le_sum
      intro sample _
      split_ifs with beats
      · rw [cross_eq_sqrt]
        apply Real.le_sqrt_of_sq_le
        have h := weight_nonnegative sample
        nlinarith [mul_nonneg h (sub_nonneg.mpr beats)]
      · rw [cross_eq_sqrt]
        exact Real.sqrt_nonneg _
    _ = (affinity p delta) ^ n := by
      unfold cross affinity
      exact (Fintype.sum_pow (fun value : Byte =>
        Real.sqrt (p value * p (value ^^^ delta))) n).symm

/-- Sum of all 30-by-255 wrong-likelihood masses. A union bound turns
    this sum into a whole-cookie wrong-answer bound once every position's
    actual RC4 affinity has the stated quantitative upper bound. -/
theorem aggregate_rival_mass_bound
    (p : Fin 30 → Byte → ℝ) (delta : Fin 255 → Byte)
    (n : Nat) (a : ℝ)
    (nonnegative : ∀ position value, 0 ≤ p position value)
    (upper : ∀ position rival, affinity (p position) (delta rival) ≤ a) :
    (∑ position : Fin 30, ∑ rival : Fin 255,
      badMass (p position) (delta rival) n) ≤ 7650 * a ^ n := by
  calc
    (∑ position : Fin 30, ∑ rival : Fin 255,
      badMass (p position) (delta rival) n) ≤
        ∑ position : Fin 30, ∑ rival : Fin 255, a ^ n := by
      apply Finset.sum_le_sum
      intro position _
      apply Finset.sum_le_sum
      intro rival _
      exact (bad_mass_le_affinity_pow (p position)
        (nonnegative position) (delta rival) n).trans (by
          gcongr
          · unfold affinity
            exact Finset.sum_nonneg (fun _ _ => Real.sqrt_nonneg _)
          · exact upper position rival)
    _ = 7650 * a ^ n := by simp [Finset.sum_const, nsmul_eq_mul]; ring

theorem aggregate_rival_mass_128
    (p : Fin 30 → Byte → ℝ) (delta : Fin 255 → Byte)
    (n : Nat) (a : ℝ)
    (nonnegative : ∀ position value, 0 ≤ p position value)
    (upper : ∀ position rival, affinity (p position) (delta rival) ≤ a)
    (budget : 7650 * a ^ n ≤ (1 / 2 : ℝ) ^ 128) :
    (∑ position : Fin 30, ∑ rival : Fin 255,
      badMass (p position) (delta rival) n) ≤ (1 / 2 : ℝ) ^ 128 := by
  exact (aggregate_rival_mass_bound p delta n a nonnegative upper).trans budget

end Cryptopals.RC4Affinity
