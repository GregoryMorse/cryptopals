import PolynomialEdfPublicCheckedWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialEdfPublicExecutionWork63

open GF128WordPolynomial GF128WordFrobenius GF128WordEDF
open PolynomialEDFMonicTreeWork63 PolynomialEDFCoveredTotalWork63
open PolynomialEDFCheckedAggregateBudget63
open PolynomialEdfPublicInputBridge63 PolynomialEdfPublicCheckedWork63

/-- Charge the covered EDF recursion tree at each actual public DDF branch.
    The branch condition and input record match `edfBucketRun` exactly. -/
noncomputable def publicRunCoveredWork : Nat → DDFState → Nat
  | 0, _ => 0
  | rounds + 1, state =>
      if unit : ddfBucket state = [1] then
        publicRunCoveredWork rounds (ddfStep state)
      else
        treeNodeCost coveredEDFNodeWork
          (denote (publicHead state unit).value).natDegree
          (publicHead state unit) +
          publicRunCoveredWork rounds (ddfStep state)

theorem public_run_work_eq_inputs (rounds : Nat) (state : DDFState) :
    publicRunCoveredWork rounds state =
      coveredTreeWork (publicInputs rounds state) := by
  induction rounds generalizing state with
  | zero => rfl
  | succ rounds ih =>
      by_cases unit : ddfBucket state = [1]
      · simp only [publicRunCoveredWork, dite_eq_left unit,
          public_inputs_unit rounds state unit]
        exact ih (ddfStep state)
      · simp only [publicRunCoveredWork, dite_eq_right unit,
          public_inputs_nonunit rounds state unit, coveredTreeWork]
        rw [ih (ddfStep state)]

theorem covered_tree_work_append (left right : List EDFBucket) :
    coveredTreeWork (left ++ right) =
      coveredTreeWork left + coveredTreeWork right := by
  induction left with
  | nil => simp [coveredTreeWork]
  | cons bucket rest ih =>
      simp only [List.cons_append, coveredTreeWork, ih]
      omega

noncomputable def publicLayerRunWork :
    (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      publicRunCoveredWork (denote entry.1).natDegree
        (PolynomialDdfDegreeBudget63.stateFor entry
          (good entry List.mem_cons_self)).algebra +
        publicLayerRunWork rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem public_layer_run_work_eq_inputs (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    publicLayerRunWork entries good =
      coveredTreeWork (publicLayerInputs entries good) := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have head := public_run_work_eq_inputs (denote entry.1).natDegree
        (PolynomialDdfDegreeBudget63.stateFor entry first).algebra
      have tail := ih later
      change publicRunCoveredWork (denote entry.1).natDegree
          (PolynomialDdfDegreeBudget63.stateFor entry first).algebra +
            publicLayerRunWork rest later =
        coveredTreeWork (publicInputs (denote entry.1).natDegree
          (PolynomialDdfDegreeBudget63.stateFor entry first).algebra ++
          publicLayerInputs rest later)
      rw [covered_tree_work_append, head, tail]

noncomputable def publicCheckedRunWork (input : SquareFreeSource63.Input) : Nat :=
  publicLayerRunWork (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)

/-- A closed bound for the covered EDF tree charge of the public DDF/EDF
    recurrence on every checked square-free layer. -/
theorem public_checked_run_work_le (input : SquareFreeSource63.Input) :
    publicCheckedRunWork input ≤
      2 * coveredEDFNodeWorkCap (denote input.value).natDegree *
        (denote input.value).natDegree := by
  have equality := public_layer_run_work_eq_inputs
    (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  change publicCheckedRunWork input =
    coveredTreeWork (publicCheckedInputs input) at equality
  rw [equality]
  exact public_checked_tree_work_le input

end Cryptopals.PolynomialEdfPublicExecutionWork63
