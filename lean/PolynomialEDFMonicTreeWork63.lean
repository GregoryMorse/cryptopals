import PolynomialEDFCandidateMonicWork63
import PolynomialEDFTreeQuotientCellWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFMonicTreeWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision
open PolynomialEDFCandidateMonicWork63 PolynomialEDFScanCount63
open PolynomialEDFTreeDivisionWork63 PolynomialEDFTreeCellWork63
open PolynomialEDFTreeQuotientCellWork63

/-- The executable first-match predicate with a chosen normalization charge.
    Both syntactic trace-split evaluations are charged for each tested pair. -/
def scanMonicCost (state : EDFBucket)
    (charge : CandidateMonicWork → Nat) :
    Option (Nat × Fin 128) × Nat :=
  findWithCost
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (fun pair => 2 * charge (candidateWithMonicWork state pair.1 pair.2))
    (scanOrder ((trimWords state.value).length - 1))

theorem scan_monic_cost_result (state : EDFBucket)
    (charge : CandidateMonicWork → Nat) :
    (scanMonicCost state charge).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCost_result _ _ _

theorem scan_monic_cost_bound (state : EDFBucket)
    (charge : CandidateMonicWork → Nat) (cap : Nat)
    (bounded : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      charge (candidateWithMonicWork state pair.1 pair.2) ≤ cap) :
    (scanMonicCost state charge).2 ≤
      (2 * cap) * (scanWithCount state).2 := by
  have doubled : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      2 * charge (candidateWithMonicWork state pair.1 pair.2) ≤
        2 * cap := by
    intro pair present
    exact Nat.mul_le_mul_left 2 (bounded pair present)
  exact findWithCost_bound _ _ _ _ doubled

def scanMonicCells (state : EDFBucket) : Nat :=
  (scanMonicCost state CandidateMonicWork.normalizationCells).2

def scanMonicFieldMul (state : EDFBucket) : Nat :=
  (scanMonicCost state CandidateMonicWork.normalizationFieldMultiplications).2

def scanMonicFieldInv (state : EDFBucket) : Nat :=
  (scanMonicCost state CandidateMonicWork.normalizationFieldInversions).2

def nodeMonicCellsCap (degree : Nat) : Nat :=
  (2 * (4 * (degree + 1))) * (128 * degree)

def nodeMonicFieldMulCap (degree : Nat) : Nat :=
  (2 * (degree + 1)) * (128 * degree)

def nodeMonicFieldInvCap (degree : Nat) : Nat :=
  2 * (128 * degree)

theorem node_monic_cells_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    nodeMonicCellsCap left ≤ nodeMonicCellsCap right := by
  unfold nodeMonicCellsCap
  gcongr

theorem node_monic_field_mul_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    nodeMonicFieldMulCap left ≤ nodeMonicFieldMulCap right := by
  unfold nodeMonicFieldMulCap
  gcongr

theorem node_monic_field_inv_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    nodeMonicFieldInvCap left ≤ nodeMonicFieldInvCap right := by
  unfold nodeMonicFieldInvCap
  gcongr

theorem scan_monic_cells_le (state : EDFBucket) :
    scanMonicCells state ≤
      nodeMonicCellsCap (denote state.value).natDegree := by
  have bounded : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      CandidateMonicWork.normalizationCells
        (candidateWithMonicWork state pair.1 pair.2) ≤
          4 * state.value.length := by
    intro pair _
    exact candidate_monic_cells_le state pair.1 pair.2
  have scan := scan_monic_cost_bound state
    CandidateMonicWork.normalizationCells (4 * state.value.length) bounded
  have count := scanWithCount_work state
  have total := scan.trans
    (Nat.mul_le_mul_left (2 * (4 * state.value.length)) count)
  rw [bucket_length_eq_degree_add_one state] at total
  exact total

theorem scan_monic_field_mul_le (state : EDFBucket) :
    scanMonicFieldMul state ≤
      nodeMonicFieldMulCap (denote state.value).natDegree := by
  have bounded : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      CandidateMonicWork.normalizationFieldMultiplications
        (candidateWithMonicWork state pair.1 pair.2) ≤
          state.value.length := by
    intro pair _
    exact candidate_monic_field_mul_le state pair.1 pair.2
  have scan := scan_monic_cost_bound state
    CandidateMonicWork.normalizationFieldMultiplications
      state.value.length bounded
  have count := scanWithCount_work state
  have total := scan.trans
    (Nat.mul_le_mul_left (2 * state.value.length) count)
  rw [bucket_length_eq_degree_add_one state] at total
  exact total

theorem scan_monic_field_inv_le (state : EDFBucket) :
    scanMonicFieldInv state ≤
      nodeMonicFieldInvCap (denote state.value).natDegree := by
  have bounded : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      CandidateMonicWork.normalizationFieldInversions
        (candidateWithMonicWork state pair.1 pair.2) ≤ 1 := by
    intro pair _
    exact candidate_monic_field_inverse_le state pair.1 pair.2
  have scan := scan_monic_cost_bound state
    CandidateMonicWork.normalizationFieldInversions 1 bounded
  have count := scanWithCount_work state
  have total := scan.trans (Nat.mul_le_mul_left 2 count)
  exact total

/-- A reusable finite EDF tree charge for any nonnegative per-node work. -/
def treeNodeCost (cost : EDFBucket → Nat) : Nat → EDFBucket → Nat
  | 0, _ => 0
  | fuel + 1, state =>
      match found : firstProperTraceSplit state.value state.nonempty state.degree with
      | none => cost state
      | some (power, bit) =>
          let proper := (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
          let children := state.traceChildren power bit proper
          cost state + treeNodeCost cost fuel children.1 +
            treeNodeCost cost fuel children.2

theorem tree_node_cost_le (cost : EDFBucket → Nat) (cap : Nat → Nat)
    (nodeBound : ∀ state : EDFBucket,
      cost state ≤ cap (denote state.value).natDegree)
    (capMono : ∀ left right, left ≤ right → cap left ≤ cap right)
    (fuel : Nat) (state : EDFBucket) :
    treeNodeCost cost fuel state ≤
      cap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  induction fuel generalizing state with
  | zero => simp [treeNodeCost]
  | succ fuel ih =>
      unfold treeNodeCost
      split
      · have root := nodeBound state
        have degreePositive := state.positiveDegree
        exact root.trans (Nat.le_mul_of_pos_right _ (by omega))
      · rename_i power bit found
        let proper := (firstProperTraceSplit_sound state.value state.nonempty
          state.degree power bit found).2
        let children := state.traceChildren power bit proper
        have valid := state.traceChildren_spec power bit proper
        have leftNonzero : denote children.1.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.1.nonempty
        have rightNonzero : denote children.2.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.2.nonempty
        let a := (denote children.1.value).natDegree
        let b := (denote children.2.value).natDegree
        let D := (denote state.value).natDegree
        have degreeSum : D = a + b := by
          dsimp [D, a, b]
          rw [← valid.2.1]
          exact Polynomial.natDegree_mul leftNonzero rightNonzero
        have aPositive : 0 < a := children.1.positiveDegree
        have bPositive : 0 < b := children.2.positiveDegree
        have leftWork := ih children.1
        have rightWork := ih children.2
        have leftCap : cap a ≤ cap D := capMono a D (by omega)
        have rightCap : cap b ≤ cap D := capMono b D (by omega)
        have leftBound : treeNodeCost cost fuel children.1 ≤
            cap D * (2 * a - 1) :=
          leftWork.trans (Nat.mul_le_mul_right _ leftCap)
        have rightBound : treeNodeCost cost fuel children.2 ≤
            cap D * (2 * b - 1) :=
          rightWork.trans (Nat.mul_le_mul_right _ rightCap)
        have root := nodeBound state
        have nodeCount : 1 + (2 * a - 1) + (2 * b - 1) =
            2 * D - 1 := by omega
        change cost state + treeNodeCost cost fuel children.1 +
            treeNodeCost cost fuel children.2 ≤ cap D * (2 * D - 1)
        calc
          _ ≤ cap D + cap D * (2 * a - 1) +
                cap D * (2 * b - 1) :=
            Nat.add_le_add (Nat.add_le_add root leftBound) rightBound
          _ = cap D * (1 + (2 * a - 1) + (2 * b - 1)) := by
            simp [Nat.mul_add, Nat.add_assoc]
          _ = _ := by rw [nodeCount]

theorem tree_monic_cells_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost scanMonicCells fuel state ≤
      nodeMonicCellsCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) :=
  tree_node_cost_le scanMonicCells nodeMonicCellsCap
    scan_monic_cells_le node_monic_cells_cap_mono fuel state

theorem tree_monic_field_mul_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost scanMonicFieldMul fuel state ≤
      nodeMonicFieldMulCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) :=
  tree_node_cost_le scanMonicFieldMul nodeMonicFieldMulCap
    scan_monic_field_mul_le node_monic_field_mul_cap_mono fuel state

theorem tree_monic_field_inv_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost scanMonicFieldInv fuel state ≤
      nodeMonicFieldInvCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) :=
  tree_node_cost_le scanMonicFieldInv nodeMonicFieldInvCap
    scan_monic_field_inv_le node_monic_field_inv_cap_mono fuel state

def treeEDFListCells (fuel : Nat) (state : EDFBucket) : Nat :=
  treeWithQuotientBudget fuel state + treeNodeCost scanMonicCells fuel state

theorem tree_edf_list_cells_le (fuel : Nat) (state : EDFBucket) :
    treeEDFListCells fuel state ≤
      (nodeWithQuotientCap (denote state.value).natDegree +
        nodeMonicCellsCap (denote state.value).natDegree) *
          (2 * (denote state.value).natDegree - 1) := by
  have division := tree_with_quotient_budget_le fuel state
  have normalization := tree_monic_cells_le fuel state
  simpa only [treeEDFListCells, Nat.add_mul] using
    (Nat.add_le_add division normalization)

end Cryptopals.PolynomialEDFMonicTreeWork63
