import PolynomialEDFPredicateListWork63
import PolynomialEDFCoveredCellTreeWork63
import PolynomialEDFTraceAccumulatorTreeWork63
import PolynomialEDFFieldBitTreeWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFCoveredTotalWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision
open GF128WordTraceAccumulatorWork63
open PolynomialEDFMonicTreeWork63
open PolynomialEDFPredicateListWork63
open PolynomialEDFCoveredCellTreeWork63
open PolynomialEDFTraceAccumulatorTreeWork63
open PolynomialEDFFieldBitTreeWork63

/-- Add the checked source-shaped list-cell and bit-position charges at one
    EDF bucket. The individual counters have distinct meanings; their sum is
    a conservative count in which each primitive charge has unit weight. -/
def coveredEDFNodeWork (state : EDFBucket) : Nat :=
  nodeSchedulePredicateCost state + coveredEDFNodeCells state +
    nodeAccumulatorCost state TraceAccumulatorWork.cells +
    nodeAccumulatorCost state TraceAccumulatorWork.xorBitPositions +
    edfFieldBitNodeCost state

def coveredEDFNodeWorkCap (degree : Nat) : Nat :=
  nodeSchedulePredicateCap degree + coveredEDFNodeCap degree +
    nodeAccumulatorCap candidateAccumulatorCellCap degree +
    nodeAccumulatorCap candidateAccumulatorXorCap degree +
    edfFieldBitNodeCap degree

theorem covered_edf_node_work_le (state : EDFBucket) :
    coveredEDFNodeWork state ≤
      coveredEDFNodeWorkCap (denote state.value).natDegree := by
  unfold coveredEDFNodeWork coveredEDFNodeWorkCap
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.add_le_add
          (node_schedule_predicate_cost_le state)
          (covered_edf_node_cells_le state))
        (node_accumulator_cells_le state))
      (node_accumulator_xors_le state))
    (edf_field_bit_node_cost_le state)

theorem covered_edf_node_work_cap_mono (left right : Nat)
    (bounded : left ≤ right) :
    coveredEDFNodeWorkCap left ≤ coveredEDFNodeWorkCap right := by
  unfold coveredEDFNodeWorkCap
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.add_le_add
          (node_schedule_predicate_cap_mono left right bounded)
          (covered_edf_node_cap_mono left right bounded))
        ((node_accumulator_cap_mono candidateAccumulatorCellCap
          candidate_accumulator_cell_cap_mono) left right bounded))
      ((node_accumulator_cap_mono candidateAccumulatorXorCap
        candidate_accumulator_xor_cap_mono) left right bounded))
    (edf_field_bit_node_cap_mono left right bounded)

/-- One root-degree expression for every currently checked EDF cost charge.
    The theorem does not cover list/library internals, non-EDF factorization,
    conversion to host languages, or the eventual end-to-end work claim. -/
theorem tree_covered_edf_node_work_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost coveredEDFNodeWork fuel state ≤
      coveredEDFNodeWorkCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  exact tree_node_cost_le coveredEDFNodeWork coveredEDFNodeWorkCap
    covered_edf_node_work_le covered_edf_node_work_cap_mono fuel state

end Cryptopals.PolynomialEDFCoveredTotalWork63
