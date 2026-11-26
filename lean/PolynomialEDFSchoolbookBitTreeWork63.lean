import GF128WordTraceSchoolbookBitWork63
import PolynomialEDFSchoolbookTreeWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFSchoolbookBitTreeWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordTrace
open GF128WordTraceSchoolbookBitWork63
open PolynomialEDFScanCount63 PolynomialEDFTreeDivisionWork63
open PolynomialEDFTreeCellWork63 PolynomialEDFMonicTreeWork63
open PolynomialEDFBucketDegree63 PolynomialEDFSchoolbookTreeWork63

/-- The first-match predicate charges both syntactic evaluations of each
    tested trace candidate's schoolbook squares. -/
def scanSchoolbookBitCost (state : EDFBucket) :
    Option (Nat × Fin 128) × Nat :=
  findWithCost
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (fun pair => 2 * (traceModWithSchoolbookBitWork state.value
      (basisMonomialWords pair.1 pair.2) state.nonempty
      (128 * state.degree)).bitCharge)
    (scanOrder ((trimWords state.value).length - 1))

theorem scan_schoolbook_bit_result (state : EDFBucket) :
    (scanSchoolbookBitCost state).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCost_result _ _ _

def nodeSchoolbookBitCap (degree : Nat) : Nat :=
  (2 * ((128 * degree) * ((degree + 1) * (degree + 1)) *
    (770 * 128))) * (128 * degree)

theorem node_schoolbook_bit_cap_eq (degree : Nat) :
    nodeSchoolbookBitCap degree =
      nodeSchoolbookFieldCap degree * (770 * 128) := by
  unfold nodeSchoolbookBitCap nodeSchoolbookFieldCap
  ring

theorem node_schoolbook_bit_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    nodeSchoolbookBitCap left ≤ nodeSchoolbookBitCap right := by
  rw [node_schoolbook_bit_cap_eq, node_schoolbook_bit_cap_eq]
  exact Nat.mul_le_mul_right (770 * 128)
    (node_schoolbook_field_cap_mono left right bound)

theorem scan_schoolbook_bit_charge_le (state : EDFBucket) :
    (scanSchoolbookBitCost state).2 ≤
      nodeSchoolbookBitCap (denote state.value).natDegree := by
  have degreeBound := bucket_degree_le_natDegree state
  have stepsBound : 128 * state.degree ≤
      128 * (denote state.value).natDegree := by omega
  have bounded : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      2 * (traceModWithSchoolbookBitWork state.value
        (basisMonomialWords pair.1 pair.2) state.nonempty
        (128 * state.degree)).bitCharge ≤
          2 * ((128 * (denote state.value).natDegree) *
            (state.value.length * state.value.length) * (770 * 128)) := by
    intro pair _
    have bitBound := trace_mod_bit_charge_le_modulus state.value
      (basisMonomialWords pair.1 pair.2) state.nonempty
      (128 * state.degree)
    have scaled := Nat.mul_le_mul_right
      ((state.value.length * state.value.length) * (770 * 128)) stepsBound
    have combined := bitBound.trans (by simpa only [Nat.mul_assoc] using scaled)
    exact Nat.mul_le_mul_left 2
      (by simpa only [Nat.mul_assoc] using combined)
  have scan : (scanSchoolbookBitCost state).2 ≤
      (2 * ((128 * (denote state.value).natDegree) *
        (state.value.length * state.value.length) * (770 * 128))) *
          (scanWithCount state).2 := by
    exact findWithCost_bound _ _ _ _ bounded
  have count := scanWithCount_work state
  have total := scan.trans
    (Nat.mul_le_mul_left
      (2 * ((128 * (denote state.value).natDegree) *
        (state.value.length * state.value.length) * (770 * 128))) count)
  rw [bucket_length_eq_degree_add_one state] at total
  exact total

theorem tree_schoolbook_bit_charge_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost (fun node => (scanSchoolbookBitCost node).2) fuel state ≤
      nodeSchoolbookBitCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  exact tree_node_cost_le _ nodeSchoolbookBitCap
    scan_schoolbook_bit_charge_le node_schoolbook_bit_cap_mono fuel state

end Cryptopals.PolynomialEDFSchoolbookBitTreeWork63
