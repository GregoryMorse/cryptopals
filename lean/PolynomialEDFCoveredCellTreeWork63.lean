import PolynomialEDFSchoolbookTreeWork63
import PolynomialEDFMonicTreeWork63
import PolynomialEDFTreeQuotientCellWork63
import PolynomialEDFCandidateUniformCellWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFCoveredCellTreeWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordTrace
open GF128WordTraceSchoolbookWork63 GF128WordSquareSchoolbookWork63
open PolynomialEDFCandidateCellWork63 PolynomialEDFCandidateMonicWork63
open PolynomialEDFCandidateUniformCellWork63 PolynomialEDFScanCellWork63
open PolynomialEDFTreeCellWork63 PolynomialEDFTreeQuotientCellWork63
open PolynomialEDFMonicTreeWork63 PolynomialEDFSchoolbookTreeWork63
open PolynomialEDFBucketDegree63

/-- Each charged candidate route returns the same executable split. -/
theorem covered_candidate_results_agree (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithCells state power bit).1 =
      (candidateWithMonicWork state power bit).result := by
  rw [candidate_with_cells_result, candidate_monic_result]

def quotientNodeCellCost (state : EDFBucket) : Nat :=
  match found : firstProperTraceSplit state.value state.nonempty state.degree with
  | none => 0
  | some (power, bit) =>
      let proper := (firstProperTraceSplit_sound state.value state.nonempty
        state.degree power bit found).2
      quotientCells state power bit proper

theorem quotient_node_cell_cost_le (state : EDFBucket) :
    quotientNodeCellCost state ≤
      quotientNodeCap (denote state.value).natDegree := by
  unfold quotientNodeCellCost
  split
  · exact Nat.zero_le _
  · rename_i power bit found
    have bound := quotient_cells_le state power bit
      ((firstProperTraceSplit_sound state.value state.nonempty
        state.degree power bit found).2)
    rw [bucket_length_eq_degree_add_one state] at bound
    exact bound

/-- `constructTraceChildren` evaluates the selected trace candidate once more
    after the first-match scan; charge the covered division, normalization,
    and schoolbook list operations of that evaluation. -/
def splitRecomputeCellCost (state : EDFBucket) : Nat :=
  match _found : firstProperTraceSplit state.value state.nonempty state.degree with
  | none => 0
  | some (power, bit) =>
      (candidateWithCells state power bit).2 +
        (candidateWithMonicWork state power bit).normalizationCells +
        (traceModWithSchoolbookWork state.value
          (basisMonomialWords power bit) state.nonempty
          (128 * state.degree)).cells

def splitRecomputeCellCap (degree : Nat) : Nat :=
  numericCellCap (degree + 1) (128 * degree) +
    4 * (degree + 1) +
    (128 * degree) * squareCellCap (degree + 1)

theorem split_recompute_cell_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    splitRecomputeCellCap left ≤ splitRecomputeCellCap right := by
  have width : left + 1 ≤ right + 1 := by omega
  have steps : 128 * left ≤ 128 * right := by omega
  have numeric := numeric_cell_cap_mono (left + 1) (right + 1)
    (128 * left) (128 * right) width steps
  have monic : 4 * (left + 1) ≤ 4 * (right + 1) :=
    Nat.mul_le_mul_left 4 width
  have square := Nat.mul_le_mul steps
    (square_cell_cap_mono (left + 1) (right + 1) width)
  unfold splitRecomputeCellCap
  exact Nat.add_le_add (Nat.add_le_add numeric monic) square

theorem split_recompute_cell_cost_le (state : EDFBucket) :
    splitRecomputeCellCost state ≤
      splitRecomputeCellCap (denote state.value).natDegree := by
  unfold splitRecomputeCellCost
  split
  · exact Nat.zero_le _
  · rename_i power bit found
    have present := (firstProperTraceSplit_sound state.value state.nonempty
      state.degree power bit found).1
    have division := scanned_candidate_cells_le state (power, bit) present
    change (candidateWithCells state power bit).2 ≤
      numericCellCap state.value.length (128 * state.degree) at division
    have degreeBound := bucket_degree_le_natDegree state
    have stepsBound : 128 * state.degree ≤
        128 * (denote state.value).natDegree := by omega
    have numeric := numeric_cell_cap_mono state.value.length
      ((denote state.value).natDegree + 1)
      (128 * state.degree) (128 * (denote state.value).natDegree)
      (by rw [bucket_length_eq_degree_add_one state]) stepsBound
    have divisionCap := division.trans numeric
    have monic := candidate_monic_cells_le state power bit
    have schoolbook := (trace_mod_schoolbook_bounds state.value
      (basisMonomialWords power bit) state.nonempty
      (128 * state.degree)).1
    have schoolScaled := Nat.mul_le_mul_right
      (squareCellCap state.value.length) stepsBound
    have schoolCap := schoolbook.trans schoolScaled
    rw [bucket_length_eq_degree_add_one state] at monic schoolCap
    unfold splitRecomputeCellCap
    exact Nat.add_le_add (Nat.add_le_add divisionCap monic) schoolCap

def coveredEDFNodeCells (state : EDFBucket) : Nat :=
  (scanWithCellBudget state).2 + scanMonicCells state +
    scanSchoolbookCells state + quotientNodeCellCost state +
    splitRecomputeCellCost state

def coveredEDFNodeCap (degree : Nat) : Nat :=
  nodeCellCap degree + nodeMonicCellsCap degree +
    nodeSchoolbookCellsCap degree + quotientNodeCap degree +
    splitRecomputeCellCap degree

theorem covered_edf_node_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    coveredEDFNodeCap left ≤ coveredEDFNodeCap right := by
  unfold coveredEDFNodeCap
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.add_le_add
          (node_cell_cap_mono left right bound)
          (node_monic_cells_cap_mono left right bound))
        (node_schoolbook_cells_cap_mono left right bound))
      (quotient_node_cap_mono left right bound))
    (split_recompute_cell_cap_mono left right bound)

theorem covered_edf_node_cells_le (state : EDFBucket) :
    coveredEDFNodeCells state ≤
      coveredEDFNodeCap (denote state.value).natDegree := by
  unfold coveredEDFNodeCells coveredEDFNodeCap
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.add_le_add
          (scan_cell_budget_le_node_cap state)
          (scan_monic_cells_le state))
        (scan_schoolbook_cells_le state))
      (quotient_node_cell_cost_le state))
    (split_recompute_cell_cost_le state)

theorem tree_covered_edf_cells_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost coveredEDFNodeCells fuel state ≤
      coveredEDFNodeCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  exact tree_node_cost_le coveredEDFNodeCells coveredEDFNodeCap
    covered_edf_node_cells_le covered_edf_node_cap_mono fuel state

end Cryptopals.PolynomialEDFCoveredCellTreeWork63
