import PolynomialEDFCandidateUniformCellWork63
import PolynomialEDFTreeDivisionWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFScanCellWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision
open PolynomialEDFScanCount63 PolynomialEDFTreeDivisionWork63
open PolynomialEDFCandidateCellWork63
open PolynomialEDFCandidateUniformCellWork63

def candidateCellCap (state : EDFBucket) : Nat :=
  state.value.length *
    (state.value.length * state.value.length +
      2 * state.value.length + 1) +
  (128 * state.degree) * ((2 * state.value.length) *
    (state.value.length * (2 * state.value.length) +
      4 * state.value.length + 1)) +
  state.value.length * (state.value.length *
    (state.value.length * state.value.length +
      2 * state.value.length + 1))

/-- The executable first-match scan with the two syntactic trace-split
    evaluations charged separately for every tested candidate. -/
def scanWithCellBudget (state : EDFBucket) :
    Option (Nat × Fin 128) × Nat :=
  findWithCost
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (fun pair => 2 * (candidateWithCells state pair.1 pair.2).2)
    (scanOrder ((trimWords state.value).length - 1))

theorem scan_with_cell_budget_result (state : EDFBucket) :
    (scanWithCellBudget state).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCost_result _ _ _

theorem scan_with_cell_budget_bound (state : EDFBucket) :
    (scanWithCellBudget state).2 ≤
      (2 * candidateCellCap state) * (scanWithCount state).2 := by
  have bounded : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      2 * (candidateWithCells state pair.1 pair.2).2 ≤
        2 * candidateCellCap state := by
    intro pair present
    exact Nat.mul_le_mul_left 2
      (scanned_candidate_cells_le state pair present)
  exact findWithCost_bound _ _ _ _ bounded

theorem scan_with_cell_budget_le (state : EDFBucket) :
    (scanWithCellBudget state).2 ≤
      (2 * candidateCellCap state) *
        (128 * (denote state.value).natDegree) := by
  have scanBound := scan_with_cell_budget_bound state
  have countBound := scanWithCount_work state
  exact scanBound.trans (Nat.mul_le_mul_left _ countBound)

end Cryptopals.PolynomialEDFScanCellWork63
