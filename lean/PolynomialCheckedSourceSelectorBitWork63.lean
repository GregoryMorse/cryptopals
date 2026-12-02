import PolynomialCheckedPrefixBitWork63
import PolynomialCheckedLinearCandidateBitWork63
import PolynomialCheckedSourceEdfAppendWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Charge the actual checked EDF selector and its recursive tree. -/
namespace Cryptopals.PolynomialCheckedSourceSelectorBitWork63

open GF128WordPolynomial GF128WordTrace GF128WordEDF
open EdfSource63 EdfWork63 EdfProperGcd63
open EdfFastPrefix63 EdfCubicIdentity63 EdfLinearScan63
open PolynomialCheckedPrefixBitWork63
open PolynomialCheckedLinearCandidateBitWork63
open PolynomialCheckedSourceCandidateBitWork63

abbrev Word := GF128Bit.Word

def fallbackChargedResult (state : EDFBucket) : Option (Nat × Fin 128) :=
  (chargedFirst (fallbackTest state)
    (fun pair => candidateBitCharge state
      (basisMonomialWords pair.1 pair.2) (128 * state.degree))
    (scanOrder (size state))).2.2

theorem fallback_charged_result (state : EDFBucket) :
    fallbackChargedResult state =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  have charged := (charged_first_refines (fallbackTest state)
    (fun pair => candidateBitCharge state
      (basisMonomialWords pair.1 pair.2) (128 * state.degree))
    (scanOrder (size state))).2
  exact charged.trans (counted_fallback_refines state)

def selectorCharged (state : EDFBucket) : Option (List Word) × Nat :=
  if size state = state.degree then (none, 0)
  else if state.degree = 1 then
    ((linearCharged state).2.2.map (traceSeed state),
      (linearCharged state).2.1)
  else
    match (chargedScan state mixedCounters).1.selected with
    | some seed => (some seed, prefixBitCharge state)
    | none =>
        (fallbackChargedResult state |>.map (fallbackSeed state),
          prefixBitCharge state + fallbackCandidateCharge state)

theorem selector_charged_result (state : EDFBucket) :
    (selectorCharged state).1 = selectSeed state := by
  unfold selectorCharged selectSeed
  rw [← prefix_result state, ← linear_charged_result state,
    ← fallback_charged_result state]
  by_cases base : size state = state.degree
  · simp [base]
  · by_cases linear : state.degree = 1
    · have notOne : size state ≠ 1 := by simpa [linear] using base
      simp [linear, notOne]
    · cases found : (chargedScan state mixedCounters).1.selected with
      | none => simp [base, linear]
      | some seed => simp [base, linear]

def selectorBitCharge (state : EDFBucket) : Nat :=
  (selectorCharged state).2

def selectorCap : Nat :=
  4264454855680 + 101654410199040

theorem selector_cap_value : selectorCap = 105918865054720 := by
  decide +kernel

theorem selector_bit_charge_le_degree_four (state : EDFBucket)
    (degreeBound : (denote state.value).natDegree ≤ 4) :
    selectorBitCharge state ≤ selectorCap := by
  have linear := linear_charged_bit_cap state degreeBound
  have prefixBound := prefix_bit_charge_numeric state degreeBound
  have fallback := fallback_candidate_charge_numeric state degreeBound
  rw [selector_cap_value]
  by_cases base : size state = state.degree
  · simp [selectorBitCharge, selectorCharged, base]
  · by_cases isLinear : state.degree = 1
    · have notOne : size state ≠ 1 := by simpa [isLinear] using base
      simp only [selectorBitCharge, selectorCharged, isLinear,
        notOne, ite_false, ite_true]
      omega
    · cases found : (chargedScan state mixedCounters).1.selected with
      | none =>
          simp only [selectorBitCharge, selectorCharged, base, ite_false,
            isLinear, found]
          omega
      | some seed =>
          simp only [selectorBitCharge, selectorCharged, base, ite_false,
            isLinear, found]
          omega

theorem selector_bit_charge_zero_at_none (state : EDFBucket)
    (exhausted : selectSeed state = none) :
    selectorBitCharge state = 0 := by
  have base := (select_none_iff state).mp exhausted
  simp [selectorBitCharge, selectorCharged, size_eq_degree, base]

def selectorTreeCharge (state : EDFBucket) : Nat :=
  match found : selectSeed state with
  | none => selectorBitCharge state
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      selectorBitCharge state + selectorTreeCharge children.left +
        selectorTreeCharge children.right
  termination_by (denote state.value).natDegree
  decreasing_by
    · exact (construct state seed (select_sound state seed found)).left_strict
    · exact (construct state seed (select_sound state seed found)).right_strict

theorem selector_tree_at_none (state : EDFBucket)
    (exhausted : selectSeed state = none) : selectorTreeCharge state = 0 := by
  rw [selectorTreeCharge]
  split
  · exact selector_bit_charge_zero_at_none state exhausted
  · rename_i seed found
    rw [exhausted] at found
    cases found

theorem selector_tree_at_some (state : EDFBucket) (seed : List Word)
    (found : selectSeed state = some seed) :
    selectorTreeCharge state =
      let children := construct state seed (select_sound state seed found)
      selectorBitCharge state + selectorTreeCharge children.left +
        selectorTreeCharge children.right := by
  rw [selectorTreeCharge]
  split
  · rename_i exhausted
    rw [exhausted] at found
    cases found
  · rename_i other selected
    have same := Option.some.inj (selected.symm.trans found)
    subst other
    rfl

theorem selector_tree_split_bound (state : EDFBucket)
    (degreeBound : (denote state.value).natDegree ≤ 4) :
    selectorTreeCharge state ≤ (run state).splits * selectorCap := by
  cases found : selectSeed state with
  | none =>
      rw [selector_tree_at_none state found, run_at_none state found]
      exact Nat.zero_le _
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      have left := selector_tree_split_bound children.left
        (Nat.le_of_lt children.left_strict |>.trans degreeBound)
      have right := selector_tree_split_bound children.right
        (Nat.le_of_lt children.right_strict |>.trans degreeBound)
      have head := selector_bit_charge_le_degree_four state degreeBound
      rw [selector_tree_at_some state seed found, run_at_some state seed found]
      change selectorBitCharge state + selectorTreeCharge children.left +
          selectorTreeCharge children.right ≤
        ((run children.left).splits + (run children.right).splits + 1) * selectorCap
      nlinarith
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem selector_tree_degree_four_numeric (state : EDFBucket)
    (degreeBound : (denote state.value).natDegree ≤ 4) :
    selectorTreeCharge state ≤ 317756595164160 := by
  have tree := selector_tree_split_bound state degreeBound
  have splits := run_split_bound state
  have count : (run state).splits ≤ 3 := by omega
  have scaled := Nat.mul_le_mul_right selectorCap count
  exact tree.trans (scaled.trans (by rw [selector_cap_value]))

end Cryptopals.PolynomialCheckedSourceSelectorBitWork63
