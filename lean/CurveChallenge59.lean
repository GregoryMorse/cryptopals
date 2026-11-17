import CurveFamilyAdmission59
import CurveFamilyProbability59

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurveChallenge59
open CurveCounterFamily59 CurveFamilyAdmission59 CurveFamilyPlan59 CurveFamilyReadout59

variable {Tag H : Type} [DecidableEq Tag] [CommGroup H] [DecidableEq H]

/-- Counts, factor selection, coordinate scanning, order screening and CRT
are executed from public input. The secret appears only in specifications. -/
noncomputable def client (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables)
    (tags : (query : Query) → Group query.1 → Tag) (observed : Query → Tag)
    (generator publicElement : H) : Option Nat :=
  let counted := CurveCounterFamily59.counts accelerated template rounds cap tables
  let queries := plan counted
  if queries.all (fun query => (source counted query).1.isSome) then
    CurveFamilyReadout59.client (bases counted) tags observed queries scalarBound generator publicElement
  else none

theorem admission_guard : (plan referenceCounts).all
    (fun query => (source referenceCounts query).1.isSome) = true := by
  rw [List.all_eq_true]
  intro query member
  exact Option.isSome_iff_ne_none.mpr (source_complete query member)

theorem client_reference (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables)
    (tags : (query : Query) → Group query.1 → Tag) (observed : Query → Tag)
    (generator publicElement : H) :
    client accelerated template rounds cap tables tags observed generator publicElement =
      CurveFamilyReadout59.client (bases referenceCounts) tags observed (plan referenceCounts)
        scalarBound generator publicElement := by
  simp only [client, computed_counts, admission_guard, ↓reduceIte]

theorem client_recovers (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables)
    (tags : (query : Query) → Group query.1 → Tag) (observed : Query → Tag)
    (secret : Nat) (generator publicElement : H) (within : secret < scalarBound)
    (honest : ∀ query ∈ plan referenceCounts, observed query = tags query (bases referenceCounts query ^ secret))
    (separated : ∀ query ∈ plan referenceCounts, ∀ guess < query.2, guess ≠ secret % query.2 →
      tags query (bases referenceCounts query ^ guess) ≠ observed query)
    (publicValue : publicElement = generator ^ secret) :
    client accelerated template rounds cap tables tags observed generator publicElement = some secret := by
  rw [client_reference]
  exact complete_client (bases referenceCounts) tags observed (plan referenceCounts) scalarBound secret generator publicElement
    (by rw [reference_plan]; decide) (fun query member => (selected_order_primes query member).pos)
    bases_exact honest separated reference_wide within publicValue

variable {Ω : Type} [Fintype Ω] [DecidableEq Ω]

/-- Every absent result, discarded admission, exhausted selector, failed CRT,
rejected public check or wrong returned scalar belongs to this one event. -/
noncomputable def wholeFailure (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables)
    (tags : Ω → (query : Query) → Group query.1 → Tag) (observed : Ω → Query → Tag)
    (secret : Nat) (generator publicElement : H) : Finset Ω :=
  Finset.univ.filter fun sample => client accelerated template rounds cap tables (tags sample)
    (observed sample) generator publicElement ≠ some secret

omit [DecidableEq Ω] in
theorem whole_failure_reference (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables)
    (tags : Ω → (query : Query) → Group query.1 → Tag) (observed : Ω → Query → Tag)
    (secret : Nat) (generator publicElement : H) :
    wholeFailure accelerated template rounds cap tables tags observed secret generator publicElement =
      CurveFamilyProbability59.readoutFailure (bases referenceCounts) tags observed secret generator publicElement := by
  simp only [wholeFailure, CurveFamilyProbability59.readoutFailure, client_reference]

theorem whole_count_bound (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables)
    (tags : Ω → (query : Query) → Group query.1 → Tag) (observed : Ω → Query → Tag)
    (secret : Nat) (generator publicElement : H) (within : secret < scalarBound)
    (honest : ∀ sample query, query ∈ plan referenceCounts →
      observed sample query = tags sample query (bases referenceCounts query ^ secret))
    (publicValue : publicElement = generator ^ secret)
    (pairLaw : ∀ query ∈ plan referenceCounts, ∀ guess < query.2, guess ≠ secret % query.2 →
      (CurveFamilyProbability59.collision (bases referenceCounts) tags observed query guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    (wholeFailure accelerated template rounds cap tables tags observed secret generator publicElement).card *
      2 ^ 128 ≤ Fintype.card Ω := by
  rw [whole_failure_reference]
  exact (Nat.mul_le_mul_left _ (show 2 ^ 128 ≤ (2 : Nat) ^ 129 by decide +kernel)).trans
    (CurveFamilyProbability59.readout_count_bound (bases referenceCounts) tags observed secret generator publicElement
      within bases_exact honest publicValue pairLaw)

theorem whole_probability_bound [Nonempty Ω]
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables)
    (tags : Ω → (query : Query) → Group query.1 → Tag) (observed : Ω → Query → Tag)
    (secret : Nat) (generator publicElement : H) (within : secret < scalarBound)
    (honest : ∀ sample query, query ∈ plan referenceCounts →
      observed sample query = tags sample query (bases referenceCounts query ^ secret))
    (publicValue : publicElement = generator ^ secret)
    (pairLaw : ∀ query ∈ plan referenceCounts, ∀ guess < query.2, guess ≠ secret % query.2 →
      (CurveFamilyProbability59.collision (bases referenceCounts) tags observed query guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    ((wholeFailure accelerated template rounds cap tables tags observed secret generator publicElement).card : Rat) /
      (Fintype.card Ω : Rat) ≤ 1 / (2 : Rat) ^ 128 := by
  have count := whole_count_bound accelerated template rounds cap tables tags observed secret generator publicElement
    within honest publicValue pairLaw
  have denominator : (0 : Rat) < Fintype.card Ω := by exact_mod_cast Fintype.card_pos
  have security : (0 : Rat) < (2 : Rat) ^ 128 := by positivity
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast count

end Cryptopals.CurveChallenge59
