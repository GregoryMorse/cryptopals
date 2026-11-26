import GF128WordTraceSchoolbookWork63
import PolynomialEDFMonicTreeWork63
import PolynomialEDFBucketDegree63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFSchoolbookTreeWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordTrace
open GF128WordTraceSchoolbookWork63 GF128WordSquareSchoolbookWork63
open PolynomialEDFScanCount63 PolynomialEDFTreeDivisionWork63
open PolynomialEDFTreeCellWork63 PolynomialEDFTreeQuotientCellWork63
open PolynomialEDFMonicTreeWork63 PolynomialEDFBucketDegree63

/-- The executable first-match predicate with both syntactic trace evaluations
    charged for a chosen schoolbook-work component. -/
def scanSchoolbookCost (state : EDFBucket)
    (charge : TraceSchoolbookWork → Nat) :
    Option (Nat × Fin 128) × Nat :=
  findWithCost
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (fun pair => 2 * charge (traceModWithSchoolbookWork state.value
      (basisMonomialWords pair.1 pair.2) state.nonempty
      (128 * state.degree)))
    (scanOrder ((trimWords state.value).length - 1))

theorem scan_schoolbook_cost_result (state : EDFBucket)
    (charge : TraceSchoolbookWork → Nat) :
    (scanSchoolbookCost state charge).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCost_result _ _ _

theorem scan_schoolbook_cost_le (state : EDFBucket)
    (charge : TraceSchoolbookWork → Nat) (cap : Nat)
    (bounded : ∀ power : Nat, ∀ bit : Fin 128,
      charge (traceModWithSchoolbookWork state.value
        (basisMonomialWords power bit) state.nonempty
        (128 * state.degree)) ≤ cap) :
    (scanSchoolbookCost state charge).2 ≤
      (2 * cap) * (128 * (denote state.value).natDegree) := by
  have perPair : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      2 * charge (traceModWithSchoolbookWork state.value
        (basisMonomialWords pair.1 pair.2) state.nonempty
        (128 * state.degree)) ≤ 2 * cap := by
    intro pair _
    exact Nat.mul_le_mul_left 2 (bounded pair.1 pair.2)
  have first : (scanSchoolbookCost state charge).2 ≤
      (2 * cap) * (scanWithCount state).2 :=
    findWithCost_bound _ _ _ _ perPair
  have count := scanWithCount_work state
  exact first.trans (Nat.mul_le_mul_left (2 * cap) count)

def scanSchoolbookCells (state : EDFBucket) : Nat :=
  (scanSchoolbookCost state TraceSchoolbookWork.cells).2

def scanSchoolbookFieldMul (state : EDFBucket) : Nat :=
  (scanSchoolbookCost state TraceSchoolbookWork.fieldMultiplications).2

def scanSchoolbookXors (state : EDFBucket) : Nat :=
  (scanSchoolbookCost state TraceSchoolbookWork.coefficientXors).2

def nodeSchoolbookCellsCap (degree : Nat) : Nat :=
  (2 * ((128 * degree) * squareCellCap (degree + 1))) *
    (128 * degree)

def nodeSchoolbookFieldCap (degree : Nat) : Nat :=
  (2 * ((128 * degree) * ((degree + 1) * (degree + 1)))) *
    (128 * degree)

theorem node_schoolbook_cells_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    nodeSchoolbookCellsCap left ≤ nodeSchoolbookCellsCap right := by
  have steps : 128 * left ≤ 128 * right := by omega
  have square := square_cell_cap_mono (left + 1) (right + 1) (by omega)
  have inner := Nat.mul_le_mul steps square
  have doubled := Nat.mul_le_mul_left 2 inner
  exact Nat.mul_le_mul doubled steps

theorem node_schoolbook_field_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    nodeSchoolbookFieldCap left ≤ nodeSchoolbookFieldCap right := by
  have steps : 128 * left ≤ 128 * right := by omega
  have width : (left + 1) * (left + 1) ≤
      (right + 1) * (right + 1) :=
    Nat.mul_le_mul (by omega) (by omega)
  have inner := Nat.mul_le_mul steps width
  have doubled := Nat.mul_le_mul_left 2 inner
  exact Nat.mul_le_mul doubled steps

theorem scan_schoolbook_cells_le (state : EDFBucket) :
    scanSchoolbookCells state ≤
      nodeSchoolbookCellsCap (denote state.value).natDegree := by
  have degreeBound := bucket_degree_le_natDegree state
  have stepsBound : 128 * state.degree ≤
      128 * (denote state.value).natDegree := by omega
  have bounded : ∀ power : Nat, ∀ bit : Fin 128,
      (traceModWithSchoolbookWork state.value
        (basisMonomialWords power bit) state.nonempty
        (128 * state.degree)).cells ≤
          (128 * (denote state.value).natDegree) *
            squareCellCap state.value.length := by
    intro power bit
    have original := (trace_mod_schoolbook_bounds state.value
      (basisMonomialWords power bit) state.nonempty
      (128 * state.degree)).1
    exact original.trans
      (Nat.mul_le_mul_right (squareCellCap state.value.length) stepsBound)
  have scan := scan_schoolbook_cost_le state TraceSchoolbookWork.cells
    ((128 * (denote state.value).natDegree) *
      squareCellCap state.value.length) bounded
  rw [bucket_length_eq_degree_add_one state] at scan
  exact scan

theorem scan_schoolbook_field_mul_le (state : EDFBucket) :
    scanSchoolbookFieldMul state ≤
      nodeSchoolbookFieldCap (denote state.value).natDegree := by
  have degreeBound := bucket_degree_le_natDegree state
  have stepsBound : 128 * state.degree ≤
      128 * (denote state.value).natDegree := by omega
  have bounded : ∀ power : Nat, ∀ bit : Fin 128,
      (traceModWithSchoolbookWork state.value
        (basisMonomialWords power bit) state.nonempty
        (128 * state.degree)).fieldMultiplications ≤
          (128 * (denote state.value).natDegree) *
            (state.value.length * state.value.length) := by
    intro power bit
    have original := (trace_mod_schoolbook_bounds state.value
      (basisMonomialWords power bit) state.nonempty
      (128 * state.degree)).2.1
    exact original.trans
      (Nat.mul_le_mul_right
        (state.value.length * state.value.length) stepsBound)
  have scan := scan_schoolbook_cost_le state
    TraceSchoolbookWork.fieldMultiplications
    ((128 * (denote state.value).natDegree) *
      (state.value.length * state.value.length)) bounded
  rw [bucket_length_eq_degree_add_one state] at scan
  exact scan

theorem scan_schoolbook_xors_le (state : EDFBucket) :
    scanSchoolbookXors state ≤
      nodeSchoolbookFieldCap (denote state.value).natDegree := by
  have degreeBound := bucket_degree_le_natDegree state
  have stepsBound : 128 * state.degree ≤
      128 * (denote state.value).natDegree := by omega
  have bounded : ∀ power : Nat, ∀ bit : Fin 128,
      (traceModWithSchoolbookWork state.value
        (basisMonomialWords power bit) state.nonempty
        (128 * state.degree)).coefficientXors ≤
          (128 * (denote state.value).natDegree) *
            (state.value.length * state.value.length) := by
    intro power bit
    have original := (trace_mod_schoolbook_bounds state.value
      (basisMonomialWords power bit) state.nonempty
      (128 * state.degree)).2.2
    exact original.trans
      (Nat.mul_le_mul_right
        (state.value.length * state.value.length) stepsBound)
  have scan := scan_schoolbook_cost_le state
    TraceSchoolbookWork.coefficientXors
    ((128 * (denote state.value).natDegree) *
      (state.value.length * state.value.length)) bounded
  rw [bucket_length_eq_degree_add_one state] at scan
  exact scan

theorem tree_schoolbook_cells_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost scanSchoolbookCells fuel state ≤
      nodeSchoolbookCellsCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) :=
  tree_node_cost_le scanSchoolbookCells nodeSchoolbookCellsCap
    scan_schoolbook_cells_le node_schoolbook_cells_cap_mono fuel state

theorem tree_schoolbook_field_mul_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost scanSchoolbookFieldMul fuel state ≤
      nodeSchoolbookFieldCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) :=
  tree_node_cost_le scanSchoolbookFieldMul nodeSchoolbookFieldCap
    scan_schoolbook_field_mul_le node_schoolbook_field_cap_mono fuel state

theorem tree_schoolbook_xors_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost scanSchoolbookXors fuel state ≤
      nodeSchoolbookFieldCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) :=
  tree_node_cost_le scanSchoolbookXors nodeSchoolbookFieldCap
    scan_schoolbook_xors_le node_schoolbook_field_cap_mono fuel state

def treeEDFWithSchoolbookCells (fuel : Nat) (state : EDFBucket) : Nat :=
  treeEDFListCells fuel state + treeNodeCost scanSchoolbookCells fuel state

theorem tree_edf_with_schoolbook_cells_le (fuel : Nat)
    (state : EDFBucket) :
    treeEDFWithSchoolbookCells fuel state ≤
      (nodeWithQuotientCap (denote state.value).natDegree +
        nodeMonicCellsCap (denote state.value).natDegree +
          nodeSchoolbookCellsCap (denote state.value).natDegree) *
            (2 * (denote state.value).natDegree - 1) := by
  have previous := tree_edf_list_cells_le fuel state
  have schoolbook := tree_schoolbook_cells_le fuel state
  simpa only [treeEDFWithSchoolbookCells, Nat.add_mul] using
    (Nat.add_le_add previous schoolbook)

end Cryptopals.PolynomialEDFSchoolbookTreeWork63
