import PolynomialEDFMonicBitTreeWork63
import PolynomialEDFSchoolbookBitTreeWork63
import PolynomialEDFDivisionBitTreeWork63
import PolynomialEDFQuotientBitTreeWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFFieldBitTreeWork63

open GF128WordEDF GF128WordPolynomial GF128WordTrace
open PolynomialEDFMonicTreeWork63
open PolynomialEDFMonicBitTreeWork63
open PolynomialEDFSchoolbookBitTreeWork63
open PolynomialEDFDivisionBitTreeWork63
open PolynomialEDFQuotientBitTreeWork63
open PolynomialEDFCandidateDivisionBitWork63
open GF128WordTraceSchoolbookBitWork63
open GF128WordDivisionBitWork63
open PolynomialEDFBucketDegree63 PolynomialEDFTreeCellWork63

/-- All three instrumented candidate scans stop at the executable first
    proper split, so their charges refer to the same tested candidates. -/
theorem charged_scans_agree (state : EDFBucket) :
    (scanMonicBitCost state).1 = (scanSchoolbookBitCost state).1 ∧
      (scanSchoolbookBitCost state).1 = (scanDivisionBitCost state).1 := by
  rw [scan_monic_bit_result, scan_schoolbook_bit_result,
    scan_division_bit_result]
  exact ⟨rfl, rfl⟩

theorem recomputed_left_child_result (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    (candidateWithDivisionBitWork state power bit).1 =
      (state.traceChildren power bit proper).1.value := by
  rw [candidate_division_bit_result]
  rfl

/-- `constructTraceChildren` recomputes the selected trace split after the
    scan, once, to construct its left child. -/
def splitRecomputeBitCost (state : EDFBucket) : Nat :=
  match _found : firstProperTraceSplit state.value state.nonempty state.degree with
  | none => 0
  | some (power, bit) =>
      candidateMonicBitCharge state power bit +
        (traceModWithSchoolbookBitWork state.value
          (basisMonomialWords power bit) state.nonempty
          (128 * state.degree)).bitCharge +
        (candidateWithDivisionBitWork state power bit).2

def splitRecomputeBitCap (degree : Nat) : Nat :=
  let width := degree + 1
  (width + 256) * (770 * 128) +
    (128 * degree) * (width * width) * (770 * 128) +
    candidateDivisionBitCap degree

theorem split_recompute_bit_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    splitRecomputeBitCap left ≤ splitRecomputeBitCap right := by
  dsimp only [splitRecomputeBitCap]
  have division := candidate_division_bit_cap_mono left right bound
  have monic : (left + 1 + 256) * (770 * 128) ≤
      (right + 1 + 256) * (770 * 128) := by gcongr
  have schoolbook :
      (128 * left) * ((left + 1) * (left + 1)) * (770 * 128) ≤
        (128 * right) * ((right + 1) * (right + 1)) * (770 * 128) := by
    gcongr
  exact Nat.add_le_add (Nat.add_le_add monic schoolbook) division

theorem split_recompute_bit_cost_le (state : EDFBucket) :
    splitRecomputeBitCost state ≤
      splitRecomputeBitCap (denote state.value).natDegree := by
  unfold splitRecomputeBitCost
  split
  · exact Nat.zero_le _
  · rename_i power bit found
    have present := (firstProperTraceSplit_sound state.value state.nonempty
      state.degree power bit found).1
    have monic := candidate_monic_bit_charge_le state power bit
    have division := scanned_candidate_division_bit_charge_le state
      (power, bit) present
    have schoolbook := trace_mod_bit_charge_le_modulus state.value
      (basisMonomialWords power bit) state.nonempty (128 * state.degree)
    have degreeBound := bucket_degree_le_natDegree state
    have stepsBound : 128 * state.degree ≤
        128 * (denote state.value).natDegree := by omega
    have schoolScaled := Nat.mul_le_mul_right
      ((state.value.length * state.value.length) * (770 * 128)) stepsBound
    have schoolCap := schoolbook.trans
      (by simpa only [Nat.mul_assoc] using schoolScaled)
    rw [bucket_length_eq_degree_add_one state] at monic schoolCap
    dsimp only [splitRecomputeBitCap]
    exact Nat.add_le_add
      (Nat.add_le_add monic
        (by simpa only [Nat.mul_assoc] using schoolCap)) division

/-- Sum only the source-shaped fixed-width field-operation charges. List
    visits, coefficient XORs, and other non-field operations are separate. -/
def edfFieldBitNodeCost (state : EDFBucket) : Nat :=
  (scanMonicBitCost state).2 +
    (scanSchoolbookBitCost state).2 +
    (scanDivisionBitCost state).2 +
    quotientNodeBitCost state + splitRecomputeBitCost state

def edfFieldBitNodeCap (degree : Nat) : Nat :=
  nodeMonicBitCap degree + nodeSchoolbookBitCap degree +
    nodeDivisionBitCap degree + quotientNodeBitCap degree +
    splitRecomputeBitCap degree

theorem edf_field_bit_node_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    edfFieldBitNodeCap left ≤ edfFieldBitNodeCap right := by
  unfold edfFieldBitNodeCap
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.add_le_add
          (node_monic_bit_cap_mono left right bound)
          (node_schoolbook_bit_cap_mono left right bound))
        (node_division_bit_cap_mono left right bound))
      (quotient_node_bit_cap_mono left right bound))
    (split_recompute_bit_cap_mono left right bound)

theorem edf_field_bit_node_cost_le (state : EDFBucket) :
    edfFieldBitNodeCost state ≤
      edfFieldBitNodeCap (denote state.value).natDegree := by
  unfold edfFieldBitNodeCost edfFieldBitNodeCap
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.add_le_add
          (scan_monic_bit_charge_le state)
          (scan_schoolbook_bit_charge_le state))
        (scan_division_bit_charge_le state))
      (quotient_node_bit_cost_le state))
    (split_recompute_bit_cost_le state)

theorem tree_edf_field_bit_charge_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost edfFieldBitNodeCost fuel state ≤
      edfFieldBitNodeCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  exact tree_node_cost_le edfFieldBitNodeCost edfFieldBitNodeCap
    edf_field_bit_node_cost_le edf_field_bit_node_cap_mono fuel state

end Cryptopals.PolynomialEDFFieldBitTreeWork63
