import Timing32NoiseBudget
import Mathlib.Probability.UniformOn
import Mathlib.Data.Int.CardIntervalMod
import Mathlib.Tactic.FieldSimp

/-! Uniform 32-bit word rejection rate for the source's bounded sampler. -/
namespace Cryptopals.NoisyTimingBudget

open Finset MeasureTheory ProbabilityTheory
open scoped ENNReal

def wordSpace : Finset ℕ := range (2 ^ 32)

private def rejectedWords (bound : Nat) : Finset ℕ :=
  Ico (2 ^ 32 - 2 ^ 32 % bound) (2 ^ 32)

theorem rejected_word_count (bound : Nat) :
    (rejectedWords bound).card = 2 ^ 32 % bound := by
  have h : 2 ^ 32 % bound ≤ 2 ^ 32 := Nat.mod_le _ _
  simp only [rejectedWords, Nat.card_Ico]
  omega

theorem uniform_word_rejection_probability (bound : Nat) :
    uniformOn (wordSpace : Set ℕ)
      {word : ℕ | ¬ word < 2 ^ 32 - 2 ^ 32 % bound} =
      (↑((2 ^ 32 : Nat) % bound) : ENNReal) / (2 ^ 32 : ENNReal) := by
  have rem : 2 ^ 32 % bound ≤ 2 ^ 32 := Nat.mod_le _ _
  have intersect : (wordSpace : Set ℕ) ∩
      {word : ℕ | ¬ word < 2 ^ 32 - 2 ^ 32 % bound} =
      (rejectedWords bound : Set ℕ) := by
    ext word
    simp only [wordSpace, rejectedWords, coe_range, Set.mem_inter_iff,
      Finset.mem_coe, Finset.mem_Ico, Set.mem_ofPred_eq, Set.mem_Iio]
    omega
  have subset : rejectedWords bound ⊆ wordSpace := by
    intro word hw
    simp only [rejectedWords, wordSpace, mem_Ico, mem_range] at *
    omega
  rw [← uniformOn_inter_self (s := (wordSpace : Set ℕ))
    (t := {word : ℕ | ¬ word < 2 ^ 32 - 2 ^ 32 % bound})
    (by exact wordSpace.finite_toSet)]
  rw [intersect, uniformOn_apply_finset]
  rw [inter_eq_right.mpr subset, rejected_word_count]
  simp only [wordSpace, card_range]
  norm_num only [show 2 ^ 32 = (4294967296 : Nat) by decide]

theorem uniform_word_rejection_half (bound : Nat)
    (positive : 0 < bound) (small : bound ≤ 8001) :
    uniformOn (wordSpace : Set ℕ)
      {word : ℕ | ¬ word < 2 ^ 32 - 2 ^ 32 % bound} ≤
      (1 / 2 : ENNReal) := by
  rw [uniform_word_rejection_probability]
  apply (ENNReal.div_le_iff (by norm_num) (by norm_num)).mpr
  have boundNat := statistical_sampler_rejection_half bound positive small
  have boundCast : (2 : ENNReal) * (↑((2 ^ 32 : Nat) % bound) : ENNReal) ≤
      (↑(2 ^ 32 : Nat) : ENNReal) := by exact_mod_cast boundNat
  have htwo : (2 : ENNReal) * (1 / 2 : ENNReal) = 1 := by
    rw [one_div]
    exact ENNReal.mul_inv_cancel (by norm_num) (by norm_num)
  have target : (↑((2 ^ 32 : Nat) % bound) : ENNReal) ≤
      (1 / 2 : ENNReal) * (↑(2 ^ 32 : Nat) : ENNReal) := by
    apply (ENNReal.mul_le_mul_iff_right (a := (2 : ENNReal))
      (by norm_num) (by norm_num)).mp
    simpa only [← mul_assoc, htwo, one_mul] using boundCast
  simpa only [Nat.cast_pow, Nat.cast_ofNat] using target

theorem accepted_word_residue_count (bound residue : Nat)
    (positive : 0 < bound) (residueBound : residue < bound) :
    ((range (2 ^ 32 - 2 ^ 32 % bound)).filter
      (fun word => word % bound = residue)).card =
      (2 ^ 32 - 2 ^ 32 % bound) / bound := by
  have limitEq : 2 ^ 32 - 2 ^ 32 % bound =
      (2 ^ 32 / bound) * bound := by
    have divmod := Nat.mod_add_div (2 ^ 32) bound
    rw [Nat.mul_comm bound (2 ^ 32 / bound)] at divmod
    omega
  have hmod : (2 ^ 32 - 2 ^ 32 % bound) % bound = 0 := by
    rw [limitEq]
    simp
  have hcount := Nat.count_modEq_card
    (b := 2 ^ 32 - 2 ^ 32 % bound) (r := bound) positive residue
  simp only [hmod, Nat.not_lt_zero, ↓reduceIte, add_zero] at hcount
  simpa only [Nat.count_eq_card_filter_range, Nat.ModEq,
    Nat.mod_eq_of_lt residueBound] using hcount

theorem accepted_word_residue_fraction (bound residue : Nat)
    (positive : 0 < bound) (small : bound ≤ 8001)
    (residueBound : residue < bound) :
    (((range (2 ^ 32 - 2 ^ 32 % bound)).filter
      (fun word => word % bound = residue)).card : ℚ) /
      (2 ^ 32 - 2 ^ 32 % bound : Nat) = 1 / bound := by
  rw [accepted_word_residue_count bound residue positive residueBound]
  have limitEq : 2 ^ 32 - 2 ^ 32 % bound =
      (2 ^ 32 / bound) * bound := by
    have divmod := Nat.mod_add_div (2 ^ 32) bound
    rw [Nat.mul_comm bound (2 ^ 32 / bound)] at divmod
    omega
  rw [limitEq]
  rw [Nat.mul_div_cancel (2 ^ 32 / bound) positive]
  have quotientPos : 0 < 2 ^ 32 / bound :=
    Nat.div_pos (by omega) positive
  have quotientNe : ((2 ^ 32 / bound : Nat) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt quotientPos)
  have boundNe : (bound : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt positive)
  push_cast
  field_simp
  exact div_self quotientNe

end Cryptopals.NoisyTimingBudget
