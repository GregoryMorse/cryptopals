import PolynomialEdfPublicInputBridge63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialEdfPublicCheckedWork63

open GF128WordPolynomial GF128WordEDF
open PolynomialEdfPublicInputBridge63
open PolynomialEDFCheckedBucketLift63 PolynomialEDFCheckedAggregateBudget63

/-- Run the public degree-budget DDF recurrence on each checked square-free
    layer, retaining the exact EDF input buckets encountered along the way. -/
noncomputable def publicLayerInputs :
    (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → List EDFBucket
  | [], _ => []
  | entry :: rest, good =>
      publicInputs (denote entry.1).natDegree
        (PolynomialDdfDegreeBudget63.stateFor entry
          (good entry List.mem_cons_self)).algebra ++
        publicLayerInputs rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem public_layer_inputs_eq_checked (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    publicLayerInputs entries good = liftLayers entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have head := public_inputs_eq_cached
        (PolynomialDdfDegreeBudget63.stateFor entry first)
      change publicInputs (denote entry.1).natDegree
          (PolynomialDdfDegreeBudget63.stateFor entry first).algebra =
        liftEntries (DdfCachedLoop63.factorDegrees
          (PolynomialDdfDegreeBudget63.stateFor entry first))
          (DdfCachedLoop63.total_classified _) at head
      have tail := ih later
      change publicInputs (denote entry.1).natDegree
          (PolynomialDdfDegreeBudget63.stateFor entry first).algebra ++
            publicLayerInputs rest later =
        liftEntries (DdfCachedLoop63.factorDegrees
          (PolynomialDdfDegreeBudget63.stateFor entry first))
          (DdfCachedLoop63.total_classified _) ++ liftLayers rest later
      rw [head, tail]

noncomputable def publicCheckedInputs (input : SquareFreeSource63.Input) :
    List EDFBucket :=
  publicLayerInputs (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)

theorem public_checked_inputs_eq_cached (input : SquareFreeSource63.Input) :
    publicCheckedInputs input = checkedBuckets input := by
  exact public_layer_inputs_eq_checked _ _

/-- The covered EDF recursion-tree work bound applies to the exact EDF
    input buckets encountered by the public DDF recurrence on every checked
    square-free layer. -/
theorem public_checked_tree_work_le (input : SquareFreeSource63.Input) :
    coveredTreeWork (publicCheckedInputs input) ≤
      2 * PolynomialEDFCoveredTotalWork63.coveredEDFNodeWorkCap
        (denote input.value).natDegree * (denote input.value).natDegree := by
  rw [public_checked_inputs_eq_cached]
  exact checked_buckets_work_le input

end Cryptopals.PolynomialEdfPublicCheckedWork63
