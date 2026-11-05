import SEAObservationEntryWork
import SEAObservationCollectionMeaning
import SEAObservationCollectionWork

set_option autoImplicit false
set_option Elab.async false

/-! R3's original-entry/collector composition. The complete entry fee is
paid once; an entry rejection never executes the collector. Both entered
and aborted outcomes retain their full arithmetic price. Prime-field
validity is an explicit mathematical domain, not a probable-prime inference. -/
namespace Cryptopals.SEAObservationEntryCollection

open SEAObservationStepContext

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEAObservationEntryWork.compute SEAObservationCollectionProgram.collect

structure Report where
  entry : SEAObservationEntryWork.Report
  collection : Option SEAObservationCollectionProgram.Report
  work : Nat
  retained : Nat

noncomputable def run (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (steps : List (Auxiliary p)) : Report :=
  let entry := SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables
  if entry.accepted then
    let collected := SEAObservationCollectionProgram.collect config steps
    ⟨entry, some collected, entry.work + collected.work + 2, collected.retained⟩
  else ⟨entry, none, entry.work + 1, 0⟩

noncomputable def budget (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (steps : List (Auxiliary p)) : Nat :=
  SEAObservationEntryWork.budget p config.a config.b raw rounds cap +
    SEAObservationCollectionWork.budget config steps + 2

theorem entry_original (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (steps : List (Auxiliary p)) :
    (run config raw rounds cap tables steps).entry =
      SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables := by
  unfold run
  dsimp only
  split <;> rfl

theorem primality_once (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (steps : List (Auxiliary p)) :
    (run config raw rounds cap tables steps).entry.primalityCalls = 1 := by
  rw [entry_original, SEAObservationEntryWork.calls_exactly_once, config.accepted]
  rfl

theorem rejected_no_collection (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (steps : List (Auxiliary p))
    (rejected : (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = false) :
    (run config raw rounds cap tables steps).collection = none ∧
      (run config raw rounds cap tables steps).work =
        (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).work + 1 ∧
      (run config raw rounds cap tables steps).retained = 0 := by
  simp only [run, rejected, Bool.false_eq_true, ite_false]
  exact ⟨rfl, rfl, rfl⟩

theorem accepted_collection (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (steps : List (Auxiliary p))
    (entered : (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = true) :
    (run config raw rounds cap tables steps).collection = some (SEAObservationCollectionProgram.collect config steps) := by
  simp only [run, entered, ite_true]

theorem has_collection_iff (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (steps : List (Auxiliary p)) :
    (run config raw rounds cap tables steps).collection.isSome = true ↔
      (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = true := by
  by_cases entered : (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = true
  · simp only [run, entered, ite_true, Option.isSome_some]
  · simp only [run, entered, ite_false, Option.isSome_none, Bool.false_eq_true]

theorem complete_cost (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (steps : List (Auxiliary p))
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p - 3)) :
    (run config raw rounds cap tables steps).work + (run config raw rounds cap tables steps).retained ≤
      budget config raw rounds cap steps := by
  have entry := SEAObservationEntryWork.complete_cost config.csharp p config.a config.b raw rounds cap tables wordWidth
  have child := SEAObservationCollectionWork.complete_cost config steps
  unfold run budget
  dsimp only
  split <;> dsimp only <;> omega

theorem reached_prefix_cost (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (selected reachedSteps : List (Auxiliary p))
    (reached : reachedSteps <+: selected)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p - 3)) :
    (run config raw rounds cap tables reachedSteps).work + (run config raw rounds cap tables reachedSteps).retained ≤
      budget config raw rounds cap selected := by
  have entry := SEAObservationEntryWork.complete_cost config.csharp p config.a config.b raw rounds cap tables wordWidth
  have child := SEAObservationCollectionWork.prefix_complete_cost config selected reachedSteps reached
  unfold run budget
  dsimp only
  split <;> dsimp only <;> omega

theorem verified_after_entry (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (steps : List (Auxiliary p))
    (checked : config.verifyObservations = true)
    (entered : (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = true) :
    ∃ child, (run config raw rounds cap tables steps).collection = some child ∧
      child.completed = true ∧ SEAObservationCollectionMeaning.StateSound config child.state ∧
      child.state.observations.length = steps.length ∧ child.state.crossChecks = steps.length ∧
      child.exactCalls = steps.length ∧
      ∀ observed ∈ child.state.observations,
        SEAObservationCacheWork.lookup observed.ell.toNat child.state.cache = some (trace config % observed.ell) := by
  refine ⟨SEAObservationCollectionProgram.collect config steps,
    accepted_collection config raw rounds cap tables steps entered, ?_⟩
  exact SEAObservationCollectionMeaning.verified_complete config steps checked

end Cryptopals.SEAObservationEntryCollection
