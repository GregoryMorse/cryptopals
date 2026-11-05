import SEACrtPreparationProgram

set_option autoImplicit false
set_option Elab.async false

/-! Original-input preparation price. Computed groups are deterministic
functions of the input observations, not a successful execution witness.
The guard pays sort/partition before rejecting. Passed guards bound every
Cartesian prefix using the generated nonempty-candidate invariant. -/
namespace Cryptopals.SEACrtPreparationWork

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59
open SEAControllerGroupPrecheck SEAControllerCombinationLengths SEAControllerCombinationList
open SEAControllerCompositeInverse59 SchoofCrtStepWork SEACrtPreparationProgram

def bits (trace : Int) (base : Nat) (state : GroupState) : Nat :=
  trace.natAbs.size + base.size + (product state.left).size + (product state.right).size + 2

def coreBudget (trace : Int) (base : Nat) (state : GroupState) (limit : Nat) : Nat :=
  SEACrtCombinationWork.limitedBudget state.left 1 limit +
    SEACrtCombinationWork.limitedBudget state.right 1 limit +
    SEACrtSignedWork.budget (product state.left) (bits trace base state) state.leftCount +
    SEACrtSignedWork.budget (product state.right) (bits trace base state) state.rightCount

def budget (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat) : Nat :=
  SEACrtOrderingWork.budget observations + SEACrtPartitionWork.budget observations +
    precheckCost (groups observations) limit + coreBudget trace base (groups observations) limit + 11

theorem values_length (observations : List Observation) : (values observations).length = candidateCount observations :=
  source_combinations_length inverse observations

theorem value_bits (csharp : Bool) (observations : List Observation) (ready : PrimeReady observations 1)
    (value : Int) (member : value ∈ values observations) : value.natAbs.size ≤ (product observations).size := by
  have canonical := SEACrtCombinationState.returned_canonical observations csharp 1 [0] (by omega) (by simp)
    (product observations, values observations) (combination_result csharp observations ready)
  exact canonical_bits value (product observations) (product observations).size (canonical.2 value member) (Nat.le_refl _)

theorem construction_complete_cost (csharp : Bool) (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat)
    (ready : PrimeReady observations base)
    (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length)
    (precheck : (groups observations).leftCount + 2 * (groups observations).rightCount ≤ limit) :
    constructionCost csharp trace base (groups observations) ≤ coreBudget trace base (groups observations) limit := by
  obtain ⟨valid, perm⟩ := groups_valid observations
  obtain ⟨leftReady, rightReady, _, _⟩ := group_domains observations base ready
  have leftNonempty : ∀ item ∈ (groups observations).left, 1 ≤ item.candidates.length := by
    intro item member
    exact nonempty item (perm.mem_iff.mp (List.mem_append_left _ member))
  have rightNonempty : ∀ item ∈ (groups observations).right, 1 ≤ item.candidates.length := by
    intro item member
    exact nonempty item (perm.mem_iff.mp (List.mem_append_right _ member))
  have leftCost := SEACrtCombinationWork.prechecked_complete_cost csharp (groups observations).left limit leftNonempty
    (by rw [← valid.1]; omega)
  have rightCost := SEACrtCombinationWork.prechecked_complete_cost csharp (groups observations).right limit rightNonempty
    (by rw [← valid.2]; omega)
  have signedLeft := SEACrtSignedWork.run_complete_cost csharp true trace base
    (product (groups observations).right) (product (groups observations).left) (values (groups observations).left)
    (bits trace base (groups observations)) (by unfold bits; omega)
    (by unfold bits; omega) (by unfold bits; omega) (by unfold bits; omega) (by unfold bits; omega)
    (fun value member => (value_bits csharp _ leftReady value member).trans (by unfold bits; omega))
  have signedRight := SEACrtSignedWork.run_complete_cost csharp false trace base
    (product (groups observations).left) (product (groups observations).right) (values (groups observations).right)
    (bits trace base (groups observations)) (by unfold bits; omega)
    (by unfold bits; omega) (by unfold bits; omega) (by unfold bits; omega) (by unfold bits; omega)
    (fun value member => (value_bits csharp _ rightReady value member).trans (by unfold bits; omega))
  rw [values_length, ← valid.1] at signedLeft
  rw [values_length, ← valid.2] at signedRight
  unfold constructionCost coreBudget
  omega

theorem complete_cost (csharp : Bool) (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat)
    (ready : PrimeReady observations base) (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (compute csharp trace base observations limit).work ≤ budget trace base observations limit := by
  have partition := SEACrtPartitionWork.preparation_complete_cost observations
  rw [work_schedule csharp trace base observations limit ready]
  by_cases exceeded : limit < (groups observations).leftCount + 2 * (groups observations).rightCount
  · simp only [exceeded, ite_true]
    unfold budget
    omega
  · have built := construction_complete_cost csharp trace base observations limit ready nonempty (by omega)
    simp only [exceeded, ite_false]
    unfold budget
    omega

end Cryptopals.SEACrtPreparationWork
