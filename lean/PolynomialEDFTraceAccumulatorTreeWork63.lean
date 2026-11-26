import GF128WordTraceAccumulatorWork63
import PolynomialEDFMonicTreeWork63
import PolynomialEDFBucketDegree63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFTraceAccumulatorTreeWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordTrace
open GF128WordTraceAccumulatorWork63 PolynomialEDFScanCount63
open PolynomialEDFTreeDivisionWork63 PolynomialEDFMonicTreeWork63
open PolynomialEDFTreeCellWork63 PolynomialEDFBucketDegree63

/-- Both syntactic predicate evaluations are charged at each tested pair. -/
def scanAccumulatorCost (state : EDFBucket)
    (charge : TraceAccumulatorWork → Nat) :
    Option (Nat × Fin 128) × Nat :=
  findWithCost
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (fun pair => 2 * charge (traceModWithAccumulatorWork state.value
      (basisMonomialWords pair.1 pair.2) state.nonempty
      (128 * state.degree)))
    (scanOrder ((trimWords state.value).length - 1))

theorem scan_accumulator_result (state : EDFBucket)
    (charge : TraceAccumulatorWork → Nat) :
    (scanAccumulatorCost state charge).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCost_result _ _ _

/-- `constructTraceChildren` evaluates the selected candidate once more. -/
def splitAccumulatorCost (state : EDFBucket)
    (charge : TraceAccumulatorWork → Nat) : Nat :=
  match _found : firstProperTraceSplit state.value state.nonempty state.degree with
  | none => 0
  | some (power, bit) =>
      charge (traceModWithAccumulatorWork state.value
        (basisMonomialWords power bit) state.nonempty
        (128 * state.degree))

def nodeAccumulatorCost (state : EDFBucket)
    (charge : TraceAccumulatorWork → Nat) : Nat :=
  (scanAccumulatorCost state charge).2 + splitAccumulatorCost state charge

def candidateAccumulatorCellCap (degree : Nat) : Nat :=
  (128 * degree) * (2 * (degree + 1))

def candidateAccumulatorXorCap (degree : Nat) : Nat :=
  (128 * degree) * (128 * (degree + 1))

def nodeAccumulatorCap (cap : Nat → Nat) (degree : Nat) : Nat :=
  (2 * (128 * degree) + 1) * cap degree

theorem candidate_accumulator_cell_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    candidateAccumulatorCellCap left ≤ candidateAccumulatorCellCap right := by
  unfold candidateAccumulatorCellCap
  gcongr

theorem candidate_accumulator_xor_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    candidateAccumulatorXorCap left ≤ candidateAccumulatorXorCap right := by
  unfold candidateAccumulatorXorCap
  gcongr

theorem node_accumulator_cap_mono (cap : Nat → Nat)
    (capMono : ∀ left right, left ≤ right → cap left ≤ cap right)
    (left right : Nat) (bound : left ≤ right) :
    nodeAccumulatorCap cap left ≤ nodeAccumulatorCap cap right := by
  unfold nodeAccumulatorCap
  exact Nat.mul_le_mul (by omega) (capMono left right bound)

theorem candidate_accumulator_cells_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (traceModWithAccumulatorWork state.value
      (basisMonomialWords power bit) state.nonempty
      (128 * state.degree)).cells ≤
        candidateAccumulatorCellCap (denote state.value).natDegree := by
  have original := (trace_mod_accumulator_bounds state.value
    (basisMonomialWords power bit) state.nonempty
    (128 * state.degree)).1
  have degreeBound := bucket_degree_le_natDegree state
  have stepsBound : 128 * state.degree ≤
      128 * (denote state.value).natDegree := by omega
  have widthEq := bucket_length_eq_degree_add_one state
  have scaled := Nat.mul_le_mul_right (2 * state.value.length) stepsBound
  rw [widthEq] at original scaled
  exact original.trans scaled

theorem candidate_accumulator_xors_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (traceModWithAccumulatorWork state.value
      (basisMonomialWords power bit) state.nonempty
      (128 * state.degree)).xorBitPositions ≤
        candidateAccumulatorXorCap (denote state.value).natDegree := by
  have original := (trace_mod_accumulator_bounds state.value
    (basisMonomialWords power bit) state.nonempty
    (128 * state.degree)).2
  have degreeBound := bucket_degree_le_natDegree state
  have stepsBound : 128 * state.degree ≤
      128 * (denote state.value).natDegree := by omega
  have widthEq := bucket_length_eq_degree_add_one state
  have scaled := Nat.mul_le_mul_right (128 * state.value.length) stepsBound
  rw [widthEq] at original scaled
  exact original.trans scaled

theorem node_accumulator_charge_le (state : EDFBucket)
    (charge : TraceAccumulatorWork → Nat) (cap : Nat)
    (bounded : ∀ power : Nat, ∀ bit : Fin 128,
      charge (traceModWithAccumulatorWork state.value
        (basisMonomialWords power bit) state.nonempty
        (128 * state.degree)) ≤ cap) :
    nodeAccumulatorCost state charge ≤
      (2 * (128 * (denote state.value).natDegree) + 1) * cap := by
  have perPair : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      2 * charge (traceModWithAccumulatorWork state.value
        (basisMonomialWords pair.1 pair.2) state.nonempty
        (128 * state.degree)) ≤ 2 * cap := by
    intro pair _
    exact Nat.mul_le_mul_left 2 (bounded pair.1 pair.2)
  have scan : (scanAccumulatorCost state charge).2 ≤
      (2 * cap) * (scanWithCount state).2 := by
    exact findWithCost_bound _ _ _ _ perPair
  have count := scanWithCount_work state
  have scanBound := scan.trans (Nat.mul_le_mul_left (2 * cap) count)
  have splitBound : splitAccumulatorCost state charge ≤ cap := by
    unfold splitAccumulatorCost
    split
    · exact Nat.zero_le _
    · rename_i power bit found
      exact bounded power bit
  unfold nodeAccumulatorCost
  calc
    _ ≤ (2 * cap) * (128 * (denote state.value).natDegree) + cap :=
      Nat.add_le_add scanBound splitBound
    _ = (2 * (128 * (denote state.value).natDegree) + 1) * cap := by ring

theorem node_accumulator_cells_le (state : EDFBucket) :
    nodeAccumulatorCost state TraceAccumulatorWork.cells ≤
      nodeAccumulatorCap candidateAccumulatorCellCap
        (denote state.value).natDegree := by
  exact node_accumulator_charge_le state _ _
    (fun power bit => candidate_accumulator_cells_le state power bit)

theorem node_accumulator_xors_le (state : EDFBucket) :
    nodeAccumulatorCost state TraceAccumulatorWork.xorBitPositions ≤
      nodeAccumulatorCap candidateAccumulatorXorCap
        (denote state.value).natDegree := by
  exact node_accumulator_charge_le state _ _
    (fun power bit => candidate_accumulator_xors_le state power bit)

theorem tree_accumulator_cells_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost (fun node => nodeAccumulatorCost node TraceAccumulatorWork.cells)
      fuel state ≤
        nodeAccumulatorCap candidateAccumulatorCellCap
          (denote state.value).natDegree *
            (2 * (denote state.value).natDegree - 1) := by
  exact tree_node_cost_le _ _ node_accumulator_cells_le
    (node_accumulator_cap_mono candidateAccumulatorCellCap
      candidate_accumulator_cell_cap_mono) fuel state

theorem tree_accumulator_xors_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost
      (fun node => nodeAccumulatorCost node TraceAccumulatorWork.xorBitPositions)
      fuel state ≤
        nodeAccumulatorCap candidateAccumulatorXorCap
          (denote state.value).natDegree *
            (2 * (denote state.value).natDegree - 1) := by
  exact tree_node_cost_le _ _ node_accumulator_xors_le
    (node_accumulator_cap_mono candidateAccumulatorXorCap
      candidate_accumulator_xor_cap_mono) fuel state

end Cryptopals.PolynomialEDFTraceAccumulatorTreeWork63
