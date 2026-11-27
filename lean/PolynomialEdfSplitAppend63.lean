import PolynomialFactorOutputCells63

set_option autoImplicit false

/-! The executable EDF recursion joins the two child lists at every split.
This module charges exactly the left-list cells copied by those joins. -/
namespace Cryptopals.PolynomialEdfSplitAppend63

open GF128WordPolynomial GF128WordEDF GF128WordDivision
open PolynomialEDFCheckedAggregateBudget63 PolynomialEDFCheckedBucketLift63
open PolynomialEdfPublicLeavesBridge63

set_option Elab.async false

def splitAppendCells : Nat → EDFBucket → Nat
  | 0, _ => 0
  | fuel + 1, state =>
      match found : firstProperTraceSplit state.value state.nonempty state.degree with
      | none => 0
      | some (power, bit) =>
          let proper := (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
          let children := state.traceChildren power bit proper
          (edfRun fuel children.1).length +
            splitAppendCells fuel children.1 + splitAppendCells fuel children.2

theorem split_append_cells_le_degree (fuel : Nat) (state : EDFBucket) :
    splitAppendCells fuel state ≤
      (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  induction fuel generalizing state with
  | zero => simp [splitAppendCells]
  | succ fuel ih =>
      unfold splitAppendCells
      split
      · simp
      · rename_i power bit found
        let proper := (firstProperTraceSplit_sound state.value state.nonempty
          state.degree power bit found).2
        let children := state.traceChildren power bit proper
        let a := (denote children.1.value).natDegree
        let b := (denote children.2.value).natDegree
        let D := (denote state.value).natDegree
        have valid := state.traceChildren_spec power bit proper
        have leftNonzero : denote children.1.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.1.nonempty
        have rightNonzero : denote children.2.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.2.nonempty
        have degreeSum : D = a + b := by
          dsimp [D, a, b]
          rw [← valid.2.1]
          exact Polynomial.natDegree_mul leftNonzero rightNonzero
        have aPositive : 0 < a := children.1.positiveDegree
        have bPositive : 0 < b := children.2.positiveDegree
        have leftLeaves := PolynomialEDFTreeBound63.leaves_le_degree fuel children.1
        have leftWork := ih children.1
        have rightWork := ih children.2
        have aSub : 2 * a - 1 + 1 = 2 * a := by omega
        have bSub : 2 * b - 1 + 1 = 2 * b := by omega
        have dSub : 2 * D - 1 + 1 = 2 * D := by omega
        have cross : a ≤ a * b := by
          nlinarith
        dsimp [a, b, D] at *
        nlinarith

/-- Copying the left child leaves at all recursive EDF joins, summed over
    the certified DDF buckets. -/
noncomputable def edfSplitAppendCells : List EDFBucket → Nat
  | [] => 0
  | bucket :: rest =>
      splitAppendCells (denote bucket.value).natDegree bucket +
        edfSplitAppendCells rest

theorem edf_split_append_cells_le_scaled (buckets : List EDFBucket) (cap : Nat)
    (degreeBound : bucketDegreeSum buckets ≤ cap) :
    edfSplitAppendCells buckets ≤ bucketDegreeSum buckets * (2 * cap - 1) := by
  induction buckets with
  | nil => simp [edfSplitAppendCells, bucketDegreeSum]
  | cons bucket rest ih =>
      let d := (denote bucket.value).natDegree
      have total : d + bucketDegreeSum rest ≤ cap := by
        simpa only [bucketDegreeSum] using degreeBound
      have headDegree : d ≤ cap := by omega
      have restDegree : bucketDegreeSum rest ≤ cap := by omega
      have head := split_append_cells_le_degree d bucket
      have coefficient : 2 * d - 1 ≤ 2 * cap - 1 := by omega
      have headScaled := head.trans (Nat.mul_le_mul_left d coefficient)
      have tailScaled := ih restDegree
      simp only [edfSplitAppendCells, bucketDegreeSum, Nat.add_mul]
      exact Nat.add_le_add headScaled tailScaled

theorem checked_edf_split_append_cells_le (input : SquareFreeSource63.Input) :
    edfSplitAppendCells (checkedBuckets input) ≤
      (denote input.value).natDegree *
        (2 * (denote input.value).natDegree - 1) := by
  have degreeBound :=
    PolynomialDdfCheckedLayerBudget63.traced_bucket_degree_le_degree input
  rw [← checked_buckets_degree_eq input] at degreeBound
  exact (edf_split_append_cells_le_scaled (checkedBuckets input)
    (denote input.value).natDegree degreeBound).trans
      (Nat.mul_le_mul_right _ degreeBound)

noncomputable def factorWordsSplitAppendCells
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) : Nat :=
  edfSplitAppendCells (checkedBuckets
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty))

theorem factor_words_split_append_cells_le
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    factorWordsSplitAppendCells value nonempty ≤
      (denote value).natDegree * (2 * (denote value).natDegree - 1) := by
  have bound := checked_edf_split_append_cells_le
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty] at bound
  exact bound

noncomputable def coveredCachedFactorWithAppends
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) : Nat :=
  PolynomialFactorOutputCells63.coveredCachedFactorWithOutput value nonempty +
    factorWordsSplitAppendCells value nonempty

theorem covered_cached_factor_with_appends_le
    (value : List GF128WordPolynomial.Word) (nonempty : trimWords value ≠ []) :
    coveredCachedFactorWithAppends value nonempty ≤
      PolynomialFactorCoveredComponents63.coveredFactorComponentsCap
        value.length (denote value).natDegree +
      PolynomialFactorCachedDdfCovered63.cachedDdfCoveredCap
        (denote value).natDegree +
      3 * (denote value).natDegree +
      (denote value).natDegree * (2 * (denote value).natDegree - 1) := by
  exact Nat.add_le_add
    (PolynomialFactorOutputCells63.covered_cached_factor_with_output_le value nonempty)
    (factor_words_split_append_cells_le value nonempty)

end Cryptopals.PolynomialEdfSplitAppend63
