import SEACrtPreparationWork

set_option autoImplicit false
set_option Elab.async false

/-! Once-only singleton pass followed by the priced two-list preparation.
The computed singleton state supplies the trace/modulus; no favorable CRT
state or inverse callback is an input. A rejected fast preparation remains
an explicit optional result for the later fallback controller. -/
namespace Cryptopals.SEACrtPreparationEntry

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59
open SEAControllerSingletonState59

structure State where
  trace : Int
  modulus : Nat
  preparation : Option SEACrtPreparationProgram.State

structure Report where
  result : Option State
  work : Nat

def compute (csharp : Bool) (observations : List Observation) (limit : Nat) : Report :=
  let single := SEACrtSingletonWork.compute csharp observations
  match single.result with
  | none => ⟨none, single.work + 1⟩
  | some (initial, remaining) =>
      let prepared := SEACrtPreparationProgram.compute csharp initial.1 initial.2 remaining limit
      ⟨some ⟨initial.1, initial.2, prepared.result⟩, single.work + prepared.work + 3⟩

def budget (observations : List Observation) (limit : Nat) : Nat :=
  let initial := singleState observations
  SEACrtSingletonWork.budget observations +
    SEACrtPreparationWork.budget initial.1 initial.2 (restrictions observations) limit + 3

theorem remaining_domain (observations : List Observation) (actual : Int)
    (ready : PrimeReady observations 1) (retains : ∀ item ∈ observations, Retains actual item) :
    PrimeReady (restrictions observations) (singleState observations).2 ∧
      ∀ item ∈ restrictions observations, 1 ≤ item.candidates.length := by
  have reordered := ready_perm observations _ (partition_perm observations).symm 1 ready
  have tail := ((ready_append (singles observations) (restrictions observations) 1).mp reordered).2
  have single := single_state_correct actual observations ready retains
  rw [Nat.one_mul, ← single.1] at tail
  refine ⟨tail, ?_⟩
  intro item member
  have original := (List.mem_filter.mp member).1
  have positive := List.length_pos_iff.mpr (retains item original).1
  omega

theorem source_result (csharp : Bool) (observations : List Observation) (limit : Nat)
    (ready : PrimeReady observations 1) :
    (compute csharp observations limit).result =
      some ⟨(singleState observations).1, (singleState observations).2,
        (SEACrtPreparationProgram.compute csharp (singleState observations).1 (singleState observations).2
          (restrictions observations) limit).result⟩ := by
  simp only [compute, SEACrtSingletonWork.source_result csharp observations ready]

theorem actual_trace (csharp : Bool) (observations : List Observation) (limit : Nat) (actual : Int)
    (ready : PrimeReady observations 1) (retains : ∀ item ∈ observations, Retains actual item)
    (state : State) (returned : (compute csharp observations limit).result = some state) :
    state.modulus = product (singles observations) ∧ actual % (state.modulus : Int) = state.trace ∧
      0 ≤ state.trace ∧ state.trace < state.modulus := by
  rw [source_result csharp observations limit ready] at returned
  have same := Option.some.inj returned
  rw [← same]
  exact single_state_correct actual observations ready retains

theorem complete_cost (csharp : Bool) (observations : List Observation) (limit : Nat) (actual : Int)
    (ready : PrimeReady observations 1) (retains : ∀ item ∈ observations, Retains actual item) :
    (compute csharp observations limit).work ≤ budget observations limit := by
  have single := SEACrtSingletonWork.complete_cost csharp observations
  obtain ⟨remainingReady, nonempty⟩ := remaining_domain observations actual ready retains
  have prepared := SEACrtPreparationWork.complete_cost csharp (singleState observations).1 (singleState observations).2
    (restrictions observations) limit remainingReady nonempty
  simp only [compute, SEACrtSingletonWork.source_result csharp observations ready]
  unfold budget
  dsimp only
  omega

theorem prepared_meaning (csharp : Bool) (observations : List Observation) (limit : Nat) (actual : Int)
    (ready : PrimeReady observations 1) (retains : ∀ item ∈ observations, Retains actual item) :
    (compute csharp observations limit).result =
      some ⟨(singleState observations).1, (singleState observations).2,
        if limit < (SEACrtPreparationProgram.groups (restrictions observations)).leftCount +
          2 * (SEACrtPreparationProgram.groups (restrictions observations)).rightCount then none
        else some (SEACrtPreparationProgram.sourceState (singleState observations).1 (singleState observations).2
          (SEACrtPreparationProgram.groups (restrictions observations)))⟩ := by
  rw [source_result csharp observations limit ready]
  rw [SEACrtPreparationProgram.prepared_result csharp _ _ _ limit (remaining_domain observations actual ready retains).1]

theorem host_agreement (observations : List Observation) (limit : Nat) (actual : Int)
    (ready : PrimeReady observations 1) (retains : ∀ item ∈ observations, Retains actual item) :
    (compute false observations limit).result = (compute true observations limit).result := by
  rw [prepared_meaning false observations limit actual ready retains, prepared_meaning true observations limit actual ready retains]

end Cryptopals.SEACrtPreparationEntry
