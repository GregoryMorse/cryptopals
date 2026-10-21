import Timing32UniformWord
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic.Ring

/-! One fixed 192-bit word per bounded choice in the certified Challenge 32
route. This is finite arithmetic; independent uniform OS output is a separate
premise of the operational probability theorem. -/
namespace Cryptopals.NoisyTimingBudget

open Finset MeasureTheory ProbabilityTheory
open scoped ENNReal

def wideWordSpace : Finset ℕ := range (2 ^ 192)

def wideLimit (bound : ℕ) : ℕ := 2 ^ 192 - 2 ^ 192 % bound

def wideBelow (word bound : ℕ) : Option ℕ :=
  if word < wideLimit bound then some (word % bound) else none

theorem wide_below_accepts_iff (word bound : ℕ) :
    (wideBelow word bound).isSome ↔ word < wideLimit bound := by
  simp [wideBelow]

theorem wide_below_some_iff (word bound residue : ℕ) :
    wideBelow word bound = some residue ↔
      word < wideLimit bound ∧ residue = word % bound := by
  by_cases accepted : word < wideLimit bound
  · simp [wideBelow, accepted, eq_comm]
  · simp [wideBelow, accepted]

theorem wide_below_result_lt (word bound residue : ℕ) (positive : 0 < bound)
    (accepted : wideBelow word bound = some residue) :
    residue < bound := by
  have h := (wide_below_some_iff word bound residue).mp accepted
  rw [h.2]
  exact Nat.mod_lt _ positive

theorem wide_rejected_word_count (bound : ℕ) :
    (Ico (wideLimit bound) (2 ^ 192)).card = 2 ^ 192 % bound := by
  have rem : 2 ^ 192 % bound ≤ 2 ^ 192 := Nat.mod_le _ _
  simp only [wideLimit, Nat.card_Ico]
  omega

theorem wide_uniform_rejection_probability (bound : ℕ) :
    uniformOn (wideWordSpace : Set ℕ)
      {word : ℕ | ¬ word < wideLimit bound} =
      (↑((2 ^ 192 : ℕ) % bound) : ENNReal) / (2 ^ 192 : ENNReal) := by
  have rem : 2 ^ 192 % bound ≤ 2 ^ 192 := Nat.mod_le _ _
  have intersect : (wideWordSpace : Set ℕ) ∩
      {word : ℕ | ¬ word < wideLimit bound} =
      (Ico (wideLimit bound) (2 ^ 192) : Finset ℕ) := by
    ext word
    simp only [wideWordSpace, wideLimit, coe_range, Set.mem_inter_iff,
      Finset.mem_coe, Finset.mem_Ico, Set.mem_ofPred_eq, Set.mem_Iio]
    omega
  have subset : Ico (wideLimit bound) (2 ^ 192) ⊆ wideWordSpace := by
    intro word hw
    simp only [wideWordSpace, mem_Ico, mem_range] at *
    omega
  rw [← uniformOn_inter_self (s := (wideWordSpace : Set ℕ))
    (t := {word : ℕ | ¬ word < wideLimit bound})
    (by exact wideWordSpace.finite_toSet)]
  rw [intersect, uniformOn_apply_finset]
  rw [inter_eq_right.mpr subset, wide_rejected_word_count]
  simp only [wideWordSpace, card_range]
  norm_num only [show 2 ^ 192 = (6277101735386680763835789423207666416102355444464034512896 : ℕ)
    by decide]

theorem wide_rejection_numerator_bound (bound : ℕ)
    (positive : 0 < bound) (small : bound ≤ 8001) :
    (2 ^ 192 % bound) * 2 ^ 179 ≤ 2 ^ 192 := by
  have rem := Nat.mod_lt (2 ^ 192) positive
  have room : 8001 * 2 ^ 179 ≤ 2 ^ 192 := by norm_num
  have remBound : 2 ^ 192 % bound ≤ 8001 := by omega
  exact (Nat.mul_le_mul_right (2 ^ 179) remBound).trans room

theorem wide_uniform_rejection_bound (bound : ℕ)
    (positive : 0 < bound) (small : bound ≤ 8001) :
    uniformOn (wideWordSpace : Set ℕ)
      {word : ℕ | ¬ word < wideLimit bound} ≤
      (1 / 2 : ENNReal) ^ 179 := by
  rw [wide_uniform_rejection_probability]
  apply (ENNReal.div_le_iff (by norm_num) (by norm_num)).mpr
  have boundNat := wide_rejection_numerator_bound bound positive small
  have boundCast : (2 ^ 179 : ENNReal) *
      (↑((2 ^ 192 : ℕ) % bound) : ENNReal) ≤
      (↑(2 ^ 192 : ℕ) : ENNReal) := by
    exact_mod_cast (by simpa only [Nat.mul_comm] using boundNat)
  have hfactor : (2 ^ 179 : ENNReal) * (1 / 2 : ENNReal) ^ 179 = 1 := by
    rw [← mul_pow]
    have half : (2 : ENNReal) * (1 / 2 : ENNReal) = 1 := by
      rw [one_div]
      exact ENNReal.mul_inv_cancel (by norm_num) (by norm_num)
    rw [half, one_pow]
  have target : (↑((2 ^ 192 : ℕ) % bound) : ENNReal) ≤
      (1 / 2 : ENNReal) ^ 179 * (↑(2 ^ 192 : ℕ) : ENNReal) := by
    apply (ENNReal.mul_le_mul_iff_right (a := (2 ^ 179 : ENNReal))
      (by norm_num) (by norm_num)).mp
    simpa only [← mul_assoc, hfactor, one_mul] using boundCast
  simpa only [Nat.cast_pow, Nat.cast_ofNat] using target

/-- Every possible bounded choice in the full configured execution is
counted, including choices on branches skipped by an early valid tag. -/
theorem wide_all_calls_rejection_bound
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω)
    [IsProbabilityMeasure P]
    (reject : Fin 26219502 → Set Ω)
    (each : ∀ index, P.real (reject index) ≤ (1 / 2 : ℝ) ^ 179) :
    P.real (⋃ index, reject index) ≤
      26219502 * (1 / 2 : ℝ) ^ 179 := by
  calc
    P.real (⋃ index, reject index) ≤
        ∑ index : Fin 26219502, P.real (reject index) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ _index : Fin 26219502, (1 / 2 : ℝ) ^ 179 := by
      apply Finset.sum_le_sum
      intro index _
      exact each index
    _ = 26219502 * (1 / 2 : ℝ) ^ 179 := by simp

theorem wide_accepted_residue_count (bound residue : ℕ)
    (positive : 0 < bound) (residueBound : residue < bound) :
    ((range (wideLimit bound)).filter
      (fun word => word % bound = residue)).card =
      (wideLimit bound) / bound := by
  have limitEq : wideLimit bound = (2 ^ 192 / bound) * bound := by
    have divmod := Nat.mod_add_div (2 ^ 192) bound
    rw [Nat.mul_comm bound (2 ^ 192 / bound)] at divmod
    unfold wideLimit
    omega
  have hmod : wideLimit bound % bound = 0 := by
    rw [limitEq]
    simp
  have hcount := Nat.count_modEq_card
    (b := wideLimit bound) (r := bound) positive residue
  simp only [hmod, Nat.not_lt_zero, ↓reduceIte, add_zero] at hcount
  simpa only [Nat.count_eq_card_filter_range, Nat.ModEq,
    Nat.mod_eq_of_lt residueBound] using hcount

theorem wide_accepted_residue_fraction (bound residue : ℕ)
    (positive : 0 < bound) (small : bound ≤ 8001)
    (residueBound : residue < bound) :
    (((range (wideLimit bound)).filter
      (fun word => word % bound = residue)).card : ℚ) /
      (wideLimit bound : ℕ) = 1 / bound := by
  rw [wide_accepted_residue_count bound residue positive residueBound]
  have limitEq : wideLimit bound = (2 ^ 192 / bound) * bound := by
    have divmod := Nat.mod_add_div (2 ^ 192) bound
    rw [Nat.mul_comm bound (2 ^ 192 / bound)] at divmod
    unfold wideLimit
    omega
  rw [limitEq]
  rw [Nat.mul_div_cancel (2 ^ 192 / bound) positive]
  have quotientPos : 0 < 2 ^ 192 / bound := Nat.div_pos (by omega) positive
  have quotientNe : ((2 ^ 192 / bound : ℕ) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt quotientPos)
  have boundNe : (bound : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt positive)
  push_cast
  field_simp
  exact div_self quotientNe

/-- The C# three-limb Horner reduction and Python's whole-word reduction
compute the same mathematical residue. -/
theorem wide_horner_remainder (high middle low bound : ℕ)
    (_positive : 0 < bound) :
    (((((high % bound) * 2 ^ 64 + middle) % bound) * 2 ^ 64 + low) % bound) =
      (high * 2 ^ 128 + middle * 2 ^ 64 + low) % bound := by
  have step (a radix tail : ℕ) :
      ((a % bound) * radix + tail) % bound =
        (a * radix + tail) % bound := by
    simp [Nat.add_mod, Nat.mul_mod]
  have inner := step high (2 ^ 64) middle
  calc
    _ = (((high * 2 ^ 64 + middle) % bound) * 2 ^ 64 + low) % bound :=
      congrArg (fun value => (value * 2 ^ 64 + low) % bound) inner
    _ = ((high * 2 ^ 64 + middle) * 2 ^ 64 + low) % bound :=
      step (high * 2 ^ 64 + middle) (2 ^ 64) low
    _ = (high * 2 ^ 128 + middle * 2 ^ 64 + low) % bound := by
      have rearrange :
          (high * 2 ^ 64 + middle) * 2 ^ 64 + low =
            high * 2 ^ 128 + middle * 2 ^ 64 + low := by
        rw [Nat.add_mul, Nat.mul_assoc, ← pow_add]
      exact congrArg (fun value => value % bound) rearrange

theorem wide_radix_remainder (bound : ℕ) :
    2 ^ 192 % bound =
      (((2 ^ 64 % bound) * (2 ^ 64 % bound) % bound) *
        (2 ^ 64 % bound)) % bound := by
  have power : (2 ^ 192 : ℕ) = (2 ^ 64) * (2 ^ 64) * (2 ^ 64) := by
    rw [← pow_add, ← pow_add]
  rw [power]
  simp only [Nat.mul_mod, Nat.mod_mod]

def wideLimbWord (high middle low : ℕ) : ℕ :=
  high * 2 ^ 128 + middle * 2 ^ 64 + low

/-- The C# top-two-max-limbs guard recognizes exactly the rejection
interval. Bounds on each limb follow from reading eight bytes. -/
theorem wide_limb_guard_iff (high middle low bound : ℕ)
    (highRange : high < 2 ^ 64) (middleRange : middle < 2 ^ 64)
    (lowRange : low < 2 ^ 64) (positive : 0 < bound)
    (small : bound ≤ 8001) :
    wideLimit bound ≤ wideLimbWord high middle low ↔
      high = 2 ^ 64 - 1 ∧ middle = 2 ^ 64 - 1 ∧
        2 ^ 64 - 2 ^ 192 % bound ≤ low := by
  have rem := Nat.mod_lt (2 ^ 192) positive
  have remSmall : 2 ^ 192 % bound < 2 ^ 64 := by omega
  have radix : 2 ^ 192 = 2 ^ 64 * 2 ^ 128 := by norm_num
  have power : 2 ^ 128 = 2 ^ 64 * 2 ^ 64 := by norm_num
  unfold wideLimit wideLimbWord
  omega

end Cryptopals.NoisyTimingBudget
