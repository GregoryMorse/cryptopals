import PolynomialEdfSplitAppend63

set_option autoImplicit false
set_option Elab.async false

/-! The executable EDF result has one singleton-list cell per terminal leaf.
The output length is therefore the terminal allocation count, independently
of the extra cells copied by recursive appends. -/
namespace Cryptopals.PolynomialEdfTerminalCells63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open PolynomialEDFCheckedAggregateBudget63 PolynomialEDFCheckedBucketLift63
open PolynomialEdfPublicLeavesBridge63

noncomputable def terminalLeafCells (fuel : Nat) (state : EDFBucket) : Nat :=
  (edfRun fuel state).length

theorem terminal_leaf_cells_eq_leaves (fuel : Nat) (state : EDFBucket) :
    terminalLeafCells fuel state = (edfRun fuel state).length := rfl

theorem terminal_leaf_cells_zero (state : EDFBucket) :
    terminalLeafCells 0 state = 1 := rfl

theorem terminal_leaf_cells_no_split (fuel : Nat) (state : EDFBucket)
    (noSplit : firstProperTraceSplit state.value state.nonempty state.degree = none) :
    terminalLeafCells (fuel + 1) state = 1 := by
  unfold terminalLeafCells edfRun
  split
  · rfl
  · simp_all

theorem terminal_leaf_cells_split (fuel : Nat) (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (found : firstProperTraceSplit state.value state.nonempty state.degree =
      some (power, bit)) :
    terminalLeafCells (fuel + 1) state =
      let proper := (firstProperTraceSplit_sound state.value state.nonempty
        state.degree power bit found).2
      let children := state.traceChildren power bit proper
      terminalLeafCells fuel children.1 + terminalLeafCells fuel children.2 := by
  simp only [terminalLeafCells]
  rw [edfRun]
  split
  · simp_all
  · rename_i splitPower splitBit splitFound
    have same : (splitPower, splitBit) = (power, bit) :=
      Option.some.inj (splitFound.symm.trans found)
    have powerEq : splitPower = power := (Prod.mk.inj same).1
    have bitEq : splitBit = bit := (Prod.mk.inj same).2
    subst splitPower
    subst splitBit
    simp [List.length_append]

theorem terminal_leaf_cells_le_degree (fuel : Nat) (state : EDFBucket) :
    terminalLeafCells fuel state ≤ (denote state.value).natDegree := by
  exact PolynomialEDFTreeBound63.leaves_le_degree fuel state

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
