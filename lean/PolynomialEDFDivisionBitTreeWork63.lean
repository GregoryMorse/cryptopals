import PolynomialEDFCandidateDivisionBitWork63
import PolynomialEDFMonicTreeWork63
import PolynomialEDFBucketDegree63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFDivisionBitTreeWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordTrace
open PolynomialEDFCandidateDivisionBitWork63
open PolynomialEDFCandidateUniformCellWork63 PolynomialEDFScanCount63
open PolynomialEDFTreeDivisionWork63 PolynomialEDFTreeCellWork63
open PolynomialEDFMonicTreeWork63 PolynomialEDFBucketDegree63
open GF128WordDivisionBitWork63

def candidateDivisionBitCap (degree : Nat) : Nat :=
  let width := degree + 1
  width * ((width + 514) * BitCap) +
    (128 * degree) * ((2 * width) * ((width + 514) * BitCap)) +
    width * (width * ((width + 514) * BitCap))

theorem candidate_division_bit_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    candidateDivisionBitCap left ≤ candidateDivisionBitCap right := by
  dsimp only [candidateDivisionBitCap]
  gcongr

theorem scanned_candidate_division_bit_charge_le (state : EDFBucket)
    (pair : Nat × Fin 128)
    (present : pair ∈ scanOrder ((trimWords state.value).length - 1)) :
    (candidateWithDivisionBitWork state pair.1 pair.2).2 ≤
      candidateDivisionBitCap (denote state.value).natDegree := by
  have seedBound := scanned_seed_length_le state pair present
  have degreeBound := bucket_degree_le_natDegree state
  have stepsBound : 128 * state.degree ≤
      128 * (denote state.value).natDegree := by omega
  have candidate := candidate_division_bit_charge_le state pair.1 pair.2
  have seedScaled := Nat.mul_le_mul_right
    ((state.value.length + 514) * BitCap) seedBound
  have stepsScaled := Nat.mul_le_mul_right
    ((2 * state.value.length) *
      ((state.value.length + 514) * BitCap)) stepsBound
  have total : (candidateWithDivisionBitWork state pair.1 pair.2).2 ≤
      state.value.length * ((state.value.length + 514) * BitCap) +
        (128 * (denote state.value).natDegree) *
          ((2 * state.value.length) *
            ((state.value.length + 514) * BitCap)) +
        state.value.length *
          (state.value.length *
            ((state.value.length + 514) * BitCap)) := by
    exact candidate.trans
      (Nat.add_le_add (Nat.add_le_add seedScaled stepsScaled) (Nat.le_refl _))
  rw [bucket_length_eq_degree_add_one state] at total
  exact total

/-- The same first-match predicate, charging the trace and GCD divisions in
    both syntactic evaluations of every tested candidate. -/
def scanDivisionBitCost (state : EDFBucket) :
    Option (Nat × Fin 128) × Nat :=
  findWithCost
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (fun pair => 2 *
      (candidateWithDivisionBitWork state pair.1 pair.2).2)
    (scanOrder ((trimWords state.value).length - 1))

theorem scan_division_bit_result (state : EDFBucket) :
    (scanDivisionBitCost state).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCost_result _ _ _

def nodeDivisionBitCap (degree : Nat) : Nat :=
  (2 * candidateDivisionBitCap degree) * (128 * degree)

theorem node_division_bit_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    nodeDivisionBitCap left ≤ nodeDivisionBitCap right := by
  unfold nodeDivisionBitCap
  have cap := candidate_division_bit_cap_mono left right bound
  gcongr

theorem scan_division_bit_charge_le (state : EDFBucket) :
    (scanDivisionBitCost state).2 ≤
      nodeDivisionBitCap (denote state.value).natDegree := by
  have bounded : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      2 * (candidateWithDivisionBitWork state pair.1 pair.2).2 ≤
        2 * candidateDivisionBitCap (denote state.value).natDegree := by
    intro pair present
    exact Nat.mul_le_mul_left 2
      (scanned_candidate_division_bit_charge_le state pair present)
  have scan : (scanDivisionBitCost state).2 ≤
      (2 * candidateDivisionBitCap (denote state.value).natDegree) *
        (scanWithCount state).2 := by
    exact findWithCost_bound _ _ _ _ bounded
  have count := scanWithCount_work state
  exact scan.trans (Nat.mul_le_mul_left
    (2 * candidateDivisionBitCap (denote state.value).natDegree) count)

theorem tree_division_bit_charge_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost (fun node => (scanDivisionBitCost node).2) fuel state ≤
      nodeDivisionBitCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  exact tree_node_cost_le _ nodeDivisionBitCap
    scan_division_bit_charge_le node_division_bit_cap_mono fuel state

end Cryptopals.PolynomialEDFDivisionBitTreeWork63
