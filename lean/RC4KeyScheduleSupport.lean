import RC4UniformBias
import Mathlib.Data.Fintype.Perm

/-! The 16-byte-key KSA has a tiny support inside the space of all byte
permutations. A uniform-random-permutation state law therefore cannot be
transferred to actual uniform-key RC4 by a small whole-state TV error. -/

namespace Cryptopals.RC4KeyScheduleSupport

set_option maxRecDepth 4096
set_option exponentiation.threshold 2048

open Cryptopals.RC4Core

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

noncomputable def reachablePermutations : Finset (Equiv.Perm Byte) :=
  (Finset.univ : Finset Key).image (fun key => (keySchedule key 256).2)

theorem every_key_reachable (key : Key) :
    (keySchedule key 256).2 ∈ reachablePermutations := by
  exact Finset.mem_image.mpr ⟨key, Finset.mem_univ _, rfl⟩

theorem all_keys_reachable_count :
    ((Finset.univ : Finset Key).filter fun key =>
      (keySchedule key 256).2 ∈ reachablePermutations).card = 2^128 := by
  simp only [every_key_reachable, Finset.filter_true]
  simp

theorem uniform_key_reachable_probability_one :
    (((Finset.univ : Finset Key).filter fun key =>
      (keySchedule key 256).2 ∈ reachablePermutations).card : ℚ) /
        (2 : ℚ)^128 = 1 := by
  rw [all_keys_reachable_count]
  norm_num

theorem reachable_card_le_keyspace :
    reachablePermutations.card ≤ 2^128 := by
  calc
    reachablePermutations.card ≤ (Finset.univ : Finset Key).card :=
      Finset.card_image_le
    _ = 2^128 := by
      simp

theorem permutation_space_card :
    Fintype.card (Equiv.Perm Byte) = Nat.factorial 256 := by
  simpa using (Fintype.card_perm (α := Byte))

/-- The KSA image occupies at most one in 2^1500 uniform permutations. -/
theorem reachable_support_tiny :
    2^1500 * reachablePermutations.card ≤ Nat.factorial 256 := by
  calc
    2^1500 * reachablePermutations.card ≤ 2^1500 * 2^128 :=
      Nat.mul_le_mul_left _ reachable_card_le_keyspace
    _ = 2^1628 := by rw [← pow_add]
    _ ≤ Nat.factorial 256 := by decide

private theorem support_gap (states : Finset (Equiv.Perm Byte))
    (bound : 2^1500 * states.card ≤ Nat.factorial 256) :
    (1 : ℚ) - (states.card : ℚ) / (Nat.factorial 256 : ℚ) ≥
      1 - (1 : ℚ) / 2^1500 := by
  have positiveFactorial : (0 : ℚ) < (Nat.factorial 256 : ℚ) := by positivity
  have positivePower : (0 : ℚ) < (2 : ℚ)^1500 := by positivity
  have support :
      (states.card : ℚ) / (Nat.factorial 256 : ℚ) ≤
        1 / (2 : ℚ)^1500 := by
    apply (div_le_div_iff₀ positiveFactorial positivePower).mpr
    norm_num only [one_mul]
    have casted :
        ((2^1500 * states.card : Nat) : ℚ) ≤
          (Nat.factorial 256 : ℚ) := by
      exact Nat.cast_le.mpr bound
    calc
      (states.card : ℚ) * (2 : ℚ)^1500 =
          ((2^1500 * states.card : Nat) : ℚ) := by
            rw [Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat]
            ring
      _ ≤ (Nat.factorial 256 : ℚ) := casted
  linarith

/-- An event has probability one under a uniform key pushed through KSA,
but at most 2^-1500 under a uniform permutation. This is a support
obstruction, not a bound on any particular RC4 output-byte statistic. -/
theorem uniform_permutation_event_gap :
    (1 : ℚ) - (reachablePermutations.card : ℚ) / (Nat.factorial 256 : ℚ) ≥
      1 - (1 : ℚ) / 2^1500 := by
  exact support_gap reachablePermutations reachable_support_tiny

noncomputable def reachableAfter (rounds : Nat) :
    Finset (Equiv.Perm Byte) :=
  (Finset.univ : Finset Key).image fun key =>
    (RC4Core.advance (RC4Core.initialState key) rounds).permutation

theorem every_key_reachable_after (rounds : Nat) (key : Key) :
    (RC4Core.advance (RC4Core.initialState key) rounds).permutation ∈
      reachableAfter rounds := by
  exact Finset.mem_image.mpr ⟨key, Finset.mem_univ _, rfl⟩

theorem uniform_key_reachable_after_probability_one (rounds : Nat) :
    (((Finset.univ : Finset Key).filter fun key =>
      (RC4Core.advance (RC4Core.initialState key) rounds).permutation ∈
        reachableAfter rounds).card : ℚ) / (2 : ℚ)^128 = 1 := by
  simp only [every_key_reachable_after, Finset.filter_true]
  norm_num

theorem reachable_after_support_tiny (rounds : Nat) :
    2^1500 * (reachableAfter rounds).card ≤ Nat.factorial 256 := by
  have cardBound :
      (reachableAfter rounds).card ≤ 2^128 := by
    calc
      (reachableAfter rounds).card ≤ (Finset.univ : Finset Key).card :=
        Finset.card_image_le
      _ = 2^128 := by simp
  calc
    2^1500 * (reachableAfter rounds).card ≤ 2^1500 * 2^128 :=
      Nat.mul_le_mul_left _ cardBound
    _ = 2^1628 := by rw [← pow_add]
    _ ≤ Nat.factorial 256 := by decide

/-- The same obstruction holds at every fixed PRGA step, including the
states immediately preceding z16 and z32. -/
theorem uniform_permutation_event_gap_after (rounds : Nat) :
    (1 : ℚ) - (reachableAfter rounds).card / (Nat.factorial 256 : ℚ) ≥
      1 - (1 : ℚ) / 2^1500 := by
  exact support_gap (reachableAfter rounds) (reachable_after_support_tiny rounds)

end Cryptopals.RC4KeyScheduleSupport
