import Fault66ScalarSamplerChoice
import Fault66FreshKeyMixture
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The 256-draw rejection sampler preserves every lower bound expressed
as an average over the nonzero scalar labels. This is an exact finite table
count, conditional on a table containing an accepted raw word. -/
namespace Cryptopals.Fault66AcceptedTableMixture

attribute [local irreducible] Finset.univ

open Cryptopals.Fault66ScalarSamplerChoice
open Cryptopals.Fault66FreshKeyMixture

private abbrev half : Nat := 2 ^ 124
private abbrev keyBound : Nat :=
  Cryptopals.Fault66UniformScalarSampler.scalarBound

def goodRaw : Fin (2 * half) → Bool :=
  Cryptopals.Rsa39FirstAcceptedLabel.rawGood 1 half keyBound

def successfulTables : Finset (Fin 256 → Fin (2 * half)) :=
  Cryptopals.Rsa39FirstPrimeLaw.successEvent goodRaw 256

def keyTables (key : Fin keyBound) :
    Finset (Fin 256 → Fin (2 * half)) :=
  Cryptopals.Rsa39FirstPrimeLaw.outputEvent goodRaw 256
    (rawOfKey key)

theorem key_tables_select_raw (key : Fin keyBound)
    (table : Fin 256 → Fin (2 * half))
    (member : table ∈ keyTables key) :
    Cryptopals.Rsa39FirstPrimeLaw.firstGood goodRaw
      (List.ofFn table) = some (rawOfKey key) := by
  change table ∈ (Finset.univ : Finset (Fin 256 → Fin (2 * half))).filter
    (fun candidate => Cryptopals.Rsa39FirstPrimeLaw.firstGood goodRaw
      (List.ofFn candidate) = some (rawOfKey key)) at member
  change table ∈ Cryptopals.Rsa39FirstPrimeLaw.outputEvent
    goodRaw 256 (rawOfKey key) at member
  exact Cryptopals.Rsa39FirstPrimeLaw.outputEvent_selects
    goodRaw 256 (rawOfKey key) table member

theorem successful_tables_positive : 0 < successfulTables.card := by
  classical
  let key : Fin keyBound := ⟨0, by decide⟩
  let table : Fin 256 → Fin (2 * half) := fun _ => rawOfKey key
  apply Finset.card_pos.mpr
  refine ⟨table, ?_⟩
  simp only [successfulTables, Cryptopals.Rsa39FirstPrimeLaw.successEvent,
    Finset.mem_filter, Finset.mem_univ, true_and]
  have first : Cryptopals.Rsa39FirstPrimeLaw.firstGood goodRaw
      (List.ofFn table) = some (rawOfKey key) := by
    change Cryptopals.Rsa39FirstPrimeLaw.firstGood goodRaw
      (List.ofFn (fun _ : Fin 256 => rawOfKey key)) =
        some (rawOfKey key)
    rw [List.ofFn_const]
    change Cryptopals.Rsa39FirstPrimeLaw.firstGood goodRaw
      (rawOfKey key :: List.replicate 255 (rawOfKey key)) =
        some (rawOfKey key)
    simp only [Cryptopals.Rsa39FirstPrimeLaw.firstGood,
      goodRaw, raw_of_key_good, ite_true]
  rw [first]
  exact Option.some_ne_none _

theorem accepted_table_weighted_count
    (fresh : Finset (Fin keyBound))
    (mass : Fin keyBound → ℚ) :
    (keyBound : ℚ) *
      (∑ key ∈ fresh, ((keyTables key).card : ℚ) * mass key) =
        (successfulTables.card : ℚ) *
          (∑ key ∈ fresh, mass key) := by
  classical
  have perKey (key : Fin keyBound) :
      (keyBound : ℚ) * ((keyTables key).card : ℚ) =
        (successfulTables.card : ℚ) := by
    exact_mod_cast accepted_key_exact_conditional_count key
  rw [Finset.mul_sum, Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro key _
  rw [← mul_assoc, perKey]

theorem accepted_table_preserves_average
    (fresh : Finset (Fin keyBound))
    (mass : Fin keyBound → ℚ) :
    (∑ key ∈ fresh, ((keyTables key).card : ℚ) * mass key) /
        successfulTables.card =
      (∑ key ∈ fresh, mass key) / keyBound := by
  have keyPositive : 0 < keyBound := by decide
  have tablesPositiveQ : (0 : ℚ) < successfulTables.card := by
    exact_mod_cast successful_tables_positive
  have keyPositiveQ : (0 : ℚ) < keyBound := by
    exact_mod_cast keyPositive
  apply (div_eq_div_iff tablesPositiveQ.ne' keyPositiveQ.ne').2
  have count := accepted_table_weighted_count fresh mass
  linear_combination count

theorem accepted_table_fresh_lower
    (bad : Finset (Fin keyBound))
    (room : 4097 * bad.card ≤ keyBound)
    (mass : Fin keyBound → ℚ)
    (freshLower : ∀ key, key ∉ bad → (1 : ℚ) / 4096 ≤ mass key) :
    (1 : ℚ) / 4097 ≤
      (∑ key ∈ (Finset.univ : Finset (Fin keyBound)).filter
        (fun key => key ∉ bad),
        ((keyTables key).card : ℚ) * mass key) /
          successfulTables.card := by
  have keyPositive : 0 < Fintype.card (Fin keyBound) := by
    simpa only [Fintype.card_fin] using (show 0 < keyBound by decide)
  have average := fresh_key_average_at_least_one_in_4097
    bad (by simpa only [Fintype.card_fin] using room)
    keyPositive mass freshLower
  rw [accepted_table_preserves_average _ mass]
  simpa only [Fintype.card_fin] using average

end Cryptopals.Fault66AcceptedTableMixture
