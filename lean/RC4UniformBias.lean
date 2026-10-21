import RC4Core
import RC4Correlation

/-! The exact z16/z32 byte law for a uniformly chosen 128-bit RC4 key.
    Its quantitative XOR-shift separation is an explicit open obligation. -/
namespace Cryptopals.RC4UniformBias

open Cryptopals.RC4Core

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

theorem keyspace_size : Fintype.card Key = 2 ^ 128 := by
  norm_num [Key, RC4Core.Key, Fintype.card_fun]

def keyCount (position : Nat) (value : Byte) : Nat :=
  ((Finset.univ : Finset Key).filter fun key => keyByte key position = value).card

def ciphertextCount (position : Nat) (plaintext ciphertext : Byte) : Nat :=
  ((Finset.univ : Finset Key).filter fun key =>
    encryptByte key position plaintext = ciphertext).card

theorem ciphertext_count_shift (position : Nat) (plaintext ciphertext : Byte) :
    ciphertextCount position plaintext ciphertext =
      keyCount position (plaintext ^^^ ciphertext) := by
  unfold ciphertextCount keyCount
  apply congrArg Finset.card
  ext key
  simp only [Finset.mem_filter, Finset.mem_univ, true_and]
  exact encryptByte_eq_iff_keyByte_eq key position plaintext ciphertext

theorem key_count_sum (position : Nat) :
    (∑ value : Byte, keyCount position value) = Fintype.card Key := by
  classical
  simpa [keyCount] using
    (Finset.sum_card_fiberwise_eq_card_filter
      (Finset.univ : Finset Key) (Finset.univ : Finset Byte)
      (fun key => keyByte key position))

noncomputable def byteProbability (position : Nat) (value : Byte) : ℝ :=
  (keyCount position value : ℝ) / Fintype.card Key

theorem byte_probability_nonnegative (position : Nat) (value : Byte) :
    0 ≤ byteProbability position value := by
  unfold byteProbability
  exact div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)

theorem byte_probability_normalized (position : Nat) :
    (∑ value : Byte, byteProbability position value) = 1 := by
  have positive : 0 < Fintype.card Key :=
    Fintype.card_pos_iff.mpr ⟨fun _ => 0⟩
  simp only [byteProbability, ← Finset.sum_div, ← Nat.cast_sum, key_count_sum]
  exact div_self (by exact_mod_cast (Nat.ne_of_gt positive))

theorem byte_probability_different_iff_count_different
    (position : Nat) (first second : Byte) :
    byteProbability position first ≠ byteProbability position second ↔
      keyCount position first ≠ keyCount position second := by
  have positive : 0 < (Fintype.card Key : ℝ) := by
    exact_mod_cast (Fintype.card_pos_iff.mpr
      (⟨fun _ => 0⟩ : Nonempty Key))
  simp only [byteProbability]
  constructor
  · intro different equal_count
    exact different (by rw [equal_count])
  · intro different equal_probability
    apply different
    exact_mod_cast (div_left_inj' positive.ne').mp equal_probability

theorem population_gap_positive_of_count_asymmetry
    (position : Nat) (delta value : Byte)
    (different : keyCount position value ≠
      keyCount position (value ^^^ delta)) :
    0 < RC4Correlation.populationScore (byteProbability position) 0 -
      RC4Correlation.populationScore (byteProbability position) delta := by
  have h := RC4Correlation.population_correct_strictly_better_of_asymmetry
    (byteProbability position) delta value
    ((byte_probability_different_iff_count_different position value
      (value ^^^ delta)).mpr different)
  linarith

set_option maxRecDepth 8192

/-- Any one unequal pair of exact key counts gives a discrete, numerical
    correlation gap. This is deliberately a tiny generic bound: it does not
    assert that RC4 actually has such a pair at positions 16 or 32. -/
theorem population_gap_at_least_of_count_asymmetry
    (position : Nat) (delta value : Byte)
    (different : keyCount position value ≠
      keyCount position (value ^^^ delta)) :
    (1 / (2 : ℝ) ^ 256) / 2 ≤
      RC4Correlation.populationScore (byteProbability position) 0 -
        RC4Correlation.populationScore (byteProbability position) delta := by
  have count_gap : 1 ≤
      |(keyCount position value : ℝ) -
        (keyCount position (value ^^^ delta) : ℝ)| := by
    rcases lt_or_gt_of_ne different with h | h
    · have h' : (keyCount position value : ℝ) + 1 ≤
          keyCount position (value ^^^ delta) := by exact_mod_cast h
      rw [abs_sub_comm, abs_of_nonneg (by linarith)]
      linarith
    · have h' : (keyCount position (value ^^^ delta) : ℝ) + 1 ≤
          keyCount position value := by exact_mod_cast h
      rw [abs_of_nonneg (by linarith)]
      linarith
  have witness : 1 / (2 : ℝ) ^ 256 ≤
      (byteProbability position value -
        byteProbability position (value ^^^ delta)) ^ 2 := by
    rw [byteProbability, byteProbability, keyspace_size]
    have positive : (0 : ℝ) < (2 : ℝ) ^ 128 := by positivity
    have distance : 1 / (2 : ℝ) ^ 128 ≤
        |(keyCount position value : ℝ) / (2 : ℝ) ^ 128 -
          (keyCount position (value ^^^ delta) : ℝ) / (2 : ℝ) ^ 128| := by
      rw [← sub_div, abs_div, abs_of_pos positive]
      exact (div_le_div_iff_of_pos_right positive).mpr count_gap
    nlinarith [sq_nonneg
      (|(keyCount position value : ℝ) / (2 : ℝ) ^ 128 -
        (keyCount position (value ^^^ delta) : ℝ) / (2 : ℝ) ^ 128| -
        1 / (2 : ℝ) ^ 128),
      sq_abs ((keyCount position value : ℝ) / (2 : ℝ) ^ 128 -
        (keyCount position (value ^^^ delta) : ℝ) / (2 : ℝ) ^ 128)]
  have sum_lower :
      (byteProbability position value -
        byteProbability position (value ^^^ delta)) ^ 2 ≤
      ∑ index : Byte,
        (byteProbability position index -
          byteProbability position (index ^^^ delta)) ^ 2 := by
    exact Finset.single_le_sum (s := Finset.univ)
      (f := fun index : Byte =>
        (byteProbability position index -
          byteProbability position (index ^^^ delta)) ^ 2)
      (fun index _ => sq_nonneg _) (Finset.mem_univ value)
  rw [RC4Correlation.population_gap_eq_half_squared_distance]
  exact (div_le_div_iff_of_pos_right (by positivity : (0 : ℝ) < 2)).mpr
    (by linarith [witness, sum_lower])

end Cryptopals.RC4UniformBias
