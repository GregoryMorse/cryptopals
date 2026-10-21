import RC4Core
import Mathlib.Data.Finset.Card
import Mathlib.Data.Fintype.Pi
import Mathlib.Data.Rat.Lemmas

/-! A 16-byte RC4 key repeats in the 256-round KSA. The random-pivot
transition used for a fresh independent key byte at every round therefore
cannot be applied to the actual 128-bit-key experiment without an additional
argument. This does not quantify any output-byte bias. -/
namespace Cryptopals.RC4KSARepeatedKey

set_option maxRecDepth 4096

open RC4Core

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def roundKey (key : Key) (round : Nat) : Byte :=
  key (Fin.ofNat 16 round)

theorem first_round_key (key : Key) : roundKey key 0 = key 0 := rfl

theorem seventeenth_round_reuses_first (key : Key) :
    roundKey key 16 = roundKey key 0 := by
  rfl

theorem first_ksa_index_reveals_first_key (key : Key) :
    (keySchedule key 1).1 = roundKey key 0 := by
  simp [keySchedule, roundKey]

theorem seventeenth_key_determined_by_first_ksa_index (key : Key) :
    roundKey key 16 = (keySchedule key 1).1 := by
  rw [seventeenth_round_reuses_first, first_ksa_index_reveals_first_key]

theorem each_first_key_value_occurs (value : Byte) :
    ∃ key : Key, roundKey key 0 = value := by
  exact ⟨fun _ => value, rfl⟩

theorem forbidden_first_seventeenth_pair (first later : Byte)
    (different : first ≠ later) :
    ¬ ∃ key : Key, roundKey key 0 = first ∧ roundKey key 16 = later := by
  rintro ⟨key, hfirst, hlater⟩
  exact different (hfirst.symm.trans ((seventeenth_round_reuses_first key).symm.trans hlater))

theorem forbidden_pair_count_zero (first later : Byte)
    (different : first ≠ later) :
    ((Finset.univ : Finset Key).filter fun key =>
      roundKey key 0 = first ∧ roundKey key 16 = later).card = 0 := by
  rw [Finset.card_eq_zero]
  apply Finset.filter_false_of_mem
  intro key _ h
  exact forbidden_first_seventeenth_pair first later different ⟨key, h⟩

theorem first_value_count_positive (value : Byte) :
    0 < ((Finset.univ : Finset Key).filter fun key =>
      roundKey key 0 = value).card := by
  apply Finset.card_pos.mpr
  obtain ⟨key, h⟩ := each_first_key_value_occurs value
  exact ⟨key, by simpa using h⟩

/-- Conditioned on the first key byte (equivalently the first KSA swap
index), the byte used in KSA round 17 has probability one of repeating it. -/
theorem conditional_repeat_probability_one (value : Byte) :
    (((Finset.univ : Finset Key).filter fun key =>
      roundKey key 0 = value ∧ roundKey key 16 = value).card : ℚ) /
      (((Finset.univ : Finset Key).filter fun key =>
        roundKey key 0 = value).card : ℚ) = 1 := by
  have same :
      ((Finset.univ : Finset Key).filter fun key =>
        roundKey key 0 = value ∧ roundKey key 16 = value) =
      ((Finset.univ : Finset Key).filter fun key =>
        roundKey key 0 = value) := by
    apply Finset.filter_congr
    intro key _
    simp only [seventeenth_round_reuses_first]
    tauto
  rw [same]
  exact div_self (by exact_mod_cast (Nat.ne_of_gt (first_value_count_positive value)))

theorem conditional_unequal_probability_zero (first later : Byte)
    (different : first ≠ later) :
    (((Finset.univ : Finset Key).filter fun key =>
      roundKey key 0 = first ∧ roundKey key 16 = later).card : ℚ) /
      (((Finset.univ : Finset Key).filter fun key =>
        roundKey key 0 = first).card : ℚ) = 0 := by
  rw [forbidden_pair_count_zero first later different]
  simp

end Cryptopals.RC4KSARepeatedKey
