import SquareFreeCoveredWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! A result-preserving trace of the square-free source recursion. It
charges the executed derivative/root primitives and the exact stable sort,
multiplicity doubling and append cells. Yun extraction has independent
source-shaped charges and is not included in this structural subtotal. -/
namespace Cryptopals.SquareFreeSourceStructuralTrace63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open SquareFreeSource63 SquareFreePrimitiveRunWork63 PolynomialEvenCoefficients63
open SquareFreeSortCellWork63 SquareFreeCandidateListWork63 SquareFreeDegreeBudget63
open GF128WordSquareFreePrimitiveWork63

def terminalNode (input : Input) (current : YunSource63.Result) :
    SquareFreeSource63.Result × Nat :=
  let sorted := sortWithCells current.entries
  (⟨sorted.1, 0, current.rounds⟩,
    (derivativeWithWork input.value).2 + sorted.2)

def recursiveNode (input : Input) (current : YunSource63.Result)
    (deeper : SquareFreeSource63.Result × Nat) :
    SquareFreeSource63.Result × Nat :=
  let doubled := doubleWithCells deeper.1.entries
  let joined := appendWithCells current.entries doubled.1
  let sorted := sortWithCells joined.1
  (⟨sorted.1, deeper.1.roots + 1,
      current.rounds + deeper.1.rounds⟩,
    (derivativeWithWork input.value).2 +
      (squareRootTrimWithWork (remaining input)).2 +
      deeper.2 + doubled.2 + joined.2 + sorted.2)

def runWithStructuralWork (input : Input) :
    SquareFreeSource63.Result × Nat :=
  let current := extraction input
  if remaining input = [1] then
    terminalNode input current
  else if accepted : oddCheck (remaining input) = true then
    recursiveNode input current (runWithStructuralWork (rootInput input))
  else False.elim (accepted (remaining_check input))
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)
theorem run_with_structural_work_result (input : Input) :
    (runWithStructuralWork input).1 = run input := by
  rw [runWithStructuralWork, run]
  simp only [remaining_check, dite_true]
  split
  · unfold terminalNode
    dsimp only
    rw [sort_with_cells_result]
  · rename_i nonunit
    unfold recursiveNode
    dsimp only
    rw [run_with_structural_work_result (rootInput input)]
    rw [double_with_cells_result, append_with_cells_result,
      sort_with_cells_result]
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem run_with_structural_work_charge (input : Input) :
    (runWithStructuralWork input).2 =
      primitiveRunWork input + candidateRunCells input +
        sortCellWork input := by
  rw [runWithStructuralWork, primitiveRunWork,
    candidateRunCells, sortCellWork]
  simp only [remaining_check, dite_true]
  split
  · rename_i unit
    simp only [terminalNode, candidateWithCells, candidateEntries,
      unit, ite_true]
    omega
  · rename_i nonunit
    unfold recursiveNode
    dsimp only
    rw [run_with_structural_work_result (rootInput input)]
    rw [run_with_structural_work_charge (rootInput input)]
    simp only [candidateWithCells, candidateEntries, nonunit, ite_false]
    rw [append_with_cells_result, double_with_cells_result]
    omega
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)
theorem structural_charge_le_covered (input : Input) :
    (runWithStructuralWork input).2 ≤
      SquareFreeCoveredWork63.coveredSquareFreeCharge input := by
  rw [run_with_structural_work_charge]
  unfold SquareFreeCoveredWork63.coveredSquareFreeCharge
    SquareFreeCoveredWork63.coveredUnitCharge
  omega

theorem structural_charge_le_degree (input : Input) :
    (runWithStructuralWork input).2 ≤
      SquareFreeCoveredWork63.coveredSquareFreeCap
        (denote input.value).natDegree := by
  exact (structural_charge_le_covered input).trans
    (SquareFreeCoveredWork63.covered_square_free_charge_le input)
end Cryptopals.SquareFreeSourceStructuralTrace63