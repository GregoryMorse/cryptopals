import GF128WordMonicBitWork63
import PolynomialEDFMonicTreeWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFMonicBitTreeWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordTrace
open GF128WordTraceDivisionWork63 GF128WordGCDCellWork63
open GF128WordMonicBitWork63 PolynomialEDFCandidateMonicWork63
open PolynomialEDFScanCount63 PolynomialEDFTreeDivisionWork63
open PolynomialEDFTreeCellWork63
open PolynomialEDFMonicTreeWork63

/-- The normalization performed by one trace-split candidate. -/
def candidateMonicBitWork (state : EDFBucket)
    (power : Nat) (bit : Fin 128) : MonicBitWork :=
  let trace := traceModWithDivisionCells state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  let gcd := gcdWordsWithCells state.value trace.1
  monicWordsWithBitWork gcd.1

theorem candidate_monic_bit_result (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateMonicBitWork state power bit).result =
      traceSplitWords state.value state.nonempty state.degree power bit := by
  have original := candidate_monic_result state power bit
  simpa only [candidateMonicBitWork, candidateWithMonicWork,
    monic_bit_result, GF128WordMonicWork63.monic_work_result] using original

/-- Exact normalization charge for one trace-split candidate. -/
def candidateMonicBitCharge (state : EDFBucket)
    (power : Nat) (bit : Fin 128) : Nat :=
  (candidateMonicBitWork state power bit).bitCharge

theorem candidate_monic_bit_charge_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    candidateMonicBitCharge state power bit ≤
      (state.value.length + 256) * (770 * 128) := by
  have lengthBound := candidate_gcd_length_le state power bit
  have bitBound := monic_bit_charge_le_length
    (gcdWordsWithCells state.value
      (traceModWithDivisionCells state.value
        (basisMonomialWords power bit) state.nonempty
        (128 * state.degree)).1).1
  exact bitBound.trans (Nat.mul_le_mul_right (770 * 128)
    (Nat.add_le_add_right lengthBound 256))

/-- The same first-match scan as executable EDF, charging both syntactic
    evaluations of each tested candidate's monic normalization. -/
def scanMonicBitCost (state : EDFBucket) :
    Option (Nat × Fin 128) × Nat :=
  findWithCost
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (fun pair => 2 * candidateMonicBitCharge state pair.1 pair.2)
    (scanOrder ((trimWords state.value).length - 1))

theorem scan_monic_bit_result (state : EDFBucket) :
    (scanMonicBitCost state).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCost_result _ _ _

def nodeMonicBitCap (degree : Nat) : Nat :=
  (2 * ((degree + 1 + 256) * (770 * 128))) * (128 * degree)

theorem node_monic_bit_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    nodeMonicBitCap left ≤ nodeMonicBitCap right := by
  unfold nodeMonicBitCap
  gcongr

theorem scan_monic_bit_charge_le (state : EDFBucket) :
    (scanMonicBitCost state).2 ≤
      nodeMonicBitCap (denote state.value).natDegree := by
  have bounded : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      2 * candidateMonicBitCharge state pair.1 pair.2 ≤
        2 * ((state.value.length + 256) * (770 * 128)) := by
    intro pair _
    exact Nat.mul_le_mul_left 2
      (candidate_monic_bit_charge_le state pair.1 pair.2)
  have scan : (scanMonicBitCost state).2 ≤
      (2 * ((state.value.length + 256) * (770 * 128))) *
        (scanWithCount state).2 := by
    exact findWithCost_bound _ _ _ _ bounded
  have count := scanWithCount_work state
  have total := scan.trans
    (Nat.mul_le_mul_left
      (2 * ((state.value.length + 256) * (770 * 128))) count)
  rw [bucket_length_eq_degree_add_one state] at total
  exact total

theorem tree_monic_bit_charge_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost (fun node => (scanMonicBitCost node).2) fuel state ≤
      nodeMonicBitCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  exact tree_node_cost_le _ nodeMonicBitCap scan_monic_bit_charge_le
    node_monic_bit_cap_mono fuel state

end Cryptopals.PolynomialEDFMonicBitTreeWork63
