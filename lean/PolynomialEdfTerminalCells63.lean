import PolynomialEdfSplitAppend63

set_option autoImplicit false
set_option Elab.async false

/-! Singleton-list allocations at terminal nodes of the executable EDF tree. -/
namespace Cryptopals.PolynomialEdfTerminalCells63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open PolynomialEDFCheckedAggregateBudget63 PolynomialEDFCheckedBucketLift63
open PolynomialEdfPublicLeavesBridge63

def terminalLeafCells : Nat → EDFBucket → Nat
  | 0, _ => 1
  | fuel + 1, state =>
      match found : firstProperTraceSplit state.value state.nonempty state.degree with
      | none => 1
      | some (power, bit) =>
          let proper := (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
          let children := state.traceChildren power bit proper
          terminalLeafCells fuel children.1 + terminalLeafCells fuel children.2

theorem terminal_leaf_cells_le_degree (fuel : Nat) (state : EDFBucket) :
    terminalLeafCells fuel state ≤ (denote state.value).natDegree := by
  induction fuel generalizing state with
  | zero =>
      simp [terminalLeafCells]
      exact state.positiveDegree
  | succ fuel ih =>
      unfold terminalLeafCells
      split
      · exact state.positiveDegree
      · rename_i power bit found
        let proper := (firstProperTraceSplit_sound state.value state.nonempty
          state.degree power bit found).2
        let children := state.traceChildren power bit proper
        have valid := state.traceChildren_spec power bit proper
        have leftNonzero : denote children.1.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.1.nonempty
        have rightNonzero : denote children.2.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.2.nonempty
        have degreeSum : (denote state.value).natDegree =
            (denote children.1.value).natDegree +
              (denote children.2.value).natDegree := by
          rw [← valid.2.1]
          exact Polynomial.natDegree_mul leftNonzero rightNonzero
        have left := ih children.1
        have right := ih children.2
        simpa only using
          (show terminalLeafCells fuel children.1 +
              terminalLeafCells fuel children.2 ≤
              (denote state.value).natDegree by omega)

noncomputable def edfTerminalLeafCells : List EDFBucket → Nat
  | [] => 0
  | bucket :: rest =>
      terminalLeafCells (denote bucket.value).natDegree bucket +
        edfTerminalLeafCells rest

theorem edf_terminal_leaf_cells_le_degree_sum (buckets : List EDFBucket) :
    edfTerminalLeafCells buckets ≤ bucketDegreeSum buckets := by
  induction buckets with
  | nil => rfl
  | cons bucket rest ih =>
      have head := terminal_leaf_cells_le_degree
        (denote bucket.value).natDegree bucket
      simp only [edfTerminalLeafCells, bucketDegreeSum]
      omega

theorem checked_edf_terminal_leaf_cells_le (input : SquareFreeSource63.Input) :
    edfTerminalLeafCells (checkedBuckets input) ≤
      (denote input.value).natDegree := by
  have degreeBound :=
    PolynomialDdfCheckedLayerBudget63.traced_bucket_degree_le_degree input
  rw [← checked_buckets_degree_eq input] at degreeBound
  exact (edf_terminal_leaf_cells_le_degree_sum (checkedBuckets input)).trans degreeBound

noncomputable def factorWordsTerminalLeafCells
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) : Nat :=
  edfTerminalLeafCells (checkedBuckets
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty))

theorem factor_words_terminal_leaf_cells_le
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    factorWordsTerminalLeafCells value nonempty ≤ (denote value).natDegree := by
  have bound := checked_edf_terminal_leaf_cells_le
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty] at bound
  exact bound

noncomputable def coveredCachedFactorWithTerminals
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) : Nat :=
  PolynomialEdfSplitAppend63.coveredCachedFactorWithAppends value nonempty +
    factorWordsTerminalLeafCells value nonempty

theorem covered_cached_factor_with_terminals_le
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    coveredCachedFactorWithTerminals value nonempty ≤
      PolynomialFactorCoveredComponents63.coveredFactorComponentsCap
        value.length (denote value).natDegree +
      PolynomialFactorCachedDdfCovered63.cachedDdfCoveredCap
        (denote value).natDegree +
      3 * (denote value).natDegree +
      (denote value).natDegree * (2 * (denote value).natDegree - 1) +
      (denote value).natDegree := by
  exact Nat.add_le_add
    (PolynomialEdfSplitAppend63.covered_cached_factor_with_appends_le value nonempty)
    (factor_words_terminal_leaf_cells_le value nonempty)

end Cryptopals.PolynomialEdfTerminalCells63
