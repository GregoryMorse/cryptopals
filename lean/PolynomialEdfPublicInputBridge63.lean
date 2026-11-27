import PolynomialDdfPublicSuffixBridge63
import PolynomialEDFCheckedBucketLift63
import GF128WordFactorization

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialEdfPublicInputBridge63

open GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordFrobenius
open GF128WordEDF GF128WordFactorization
open DdfCachedLoop63 PolynomialDdfPublicPrefixBridge63
open PolynomialDdfPublicSuffixBridge63 PolynomialEDFCheckedBucketLift63
open PolynomialEDFCheckedAggregateBudget63 PolynomialWordCanonical

/-- The public EDF branch guard is exactly the nonunit DDF-bucket test. -/
theorem public_bucket_length_gt_one_iff_nonunit (state : DDFState) :
    1 < (ddfBucket state).length ↔ ddfBucket state ≠ [1] := by
  have length := ddfBucket_length_eq_degree_add_one state
  have canonical : trimWords (ddfBucket state) = ddfBucket state :=
    monicGcdWords_canonical _ _
  constructor
  · intro positive unit
    simp [unit] at positive
  · intro nonunit
    by_contra notPositive
    have zero : (denote (ddfBucket state)).natDegree = 0 := by omega
    have polynomialOne : denote (ddfBucket state) = 1 :=
      (ddfBucket_monic state).natDegree_eq_zero.mp zero
    exact nonunit ((canonical_one_iff _ canonical).mpr polynomialOne)

noncomputable def publicHead (state : DDFState)
    (nonunit : ddfBucket state ≠ [1]) : EDFBucket :=
  fromDDFBucket state (by
    have positive := (public_bucket_length_gt_one_iff_nonunit state).mpr nonunit
    have length := ddfBucket_length_eq_degree_add_one state
    omega)

theorem public_head_eq_classified (state : DDFState)
    (nonunit : ddfBucket state ≠ [1])
    (quality : Classified (ddfBucket state, state.degree)) :
    publicHead state nonunit = classifiedBucket
      (ddfBucket state, state.degree) quality := by
  rfl

theorem public_head_fuel_eq_degree (state : DDFState)
    (nonunit : ddfBucket state ≠ [1]) :
    (trimWords (publicHead state nonunit).value).length - 1 =
      (denote (publicHead state nonunit).value).natDegree := by
  have length := canonical_length_eq_degree_add_one
    (publicHead state nonunit).value (publicHead state nonunit).nonempty
  rw [denote_trimWords] at length
  omega

theorem edf_bucket_run_unit (state : DDFState)
    (unit : ddfBucket state = [1]) : edfBucketRun state = [] := by
  have notPositive : ¬ 1 < (ddfBucket state).length := by simp [unit]
  simp only [edfBucketRun, dite_eq_right notPositive]

/-- The public EDF invocation uses this exact certified bucket and the
    polynomial-degree fuel charged by the covered recursion-tree model. -/
theorem edf_bucket_run_nonunit (state : DDFState)
    (nonunit : ddfBucket state ≠ [1]) :
    edfBucketRun state =
      edfRun (denote (publicHead state nonunit).value).natDegree
        (publicHead state nonunit) := by
  have positive := (public_bucket_length_gt_one_iff_nonunit state).mpr nonunit
  simp only [edfBucketRun, dite_eq_left positive]
  change edfRun ((trimWords (publicHead state nonunit).value).length - 1)
      (publicHead state nonunit) =
    edfRun (denote (publicHead state nonunit).value).natDegree
      (publicHead state nonunit)
  rw [public_head_fuel_eq_degree]

/-- The ordered EDF inputs corresponding to the public DDF recurrence. -/
noncomputable def publicInputs (rounds : Nat) (state : DDFState) : List EDFBucket :=
  liftEntries (publicBuckets rounds state) (public_bucket_classified rounds state)

theorem public_inputs_unit (rounds : Nat) (state : DDFState)
    (unit : ddfBucket state = [1]) :
    publicInputs (rounds + 1) state = publicInputs rounds (ddfStep state) := by
  simp only [publicInputs, publicBuckets, unit, ite_true]

theorem public_inputs_nonunit (rounds : Nat) (state : DDFState)
    (nonunit : ddfBucket state ≠ [1]) :
    publicInputs (rounds + 1) state =
      publicHead state nonunit :: publicInputs rounds (ddfStep state) := by
  simp only [publicInputs, publicBuckets, nonunit, ite_false, liftEntries]
  rw [public_head_eq_classified]

/-- For any cached controller state, the EDF inputs of the complete public
    degree-budget DDF run are exactly its certified source buckets. -/
private theorem lift_entries_congr (left right : List DdfCachedLoop63.Entry)
    (same : left = right)
    (leftQuality : ∀ entry ∈ left, Classified entry)
    (rightQuality : ∀ entry ∈ right, Classified entry) :
    liftEntries left leftQuality = liftEntries right rightQuality := by
  cases same
  rfl

theorem public_inputs_eq_cached (state : DdfCachedState63.State) :
    publicInputs (denote state.algebra.current).natDegree state.algebra =
      liftEntries (factorDegrees state) (total_classified state) := by
  unfold publicInputs
  exact (lift_entries_congr (factorDegrees state)
    (publicBuckets (denote state.algebra.current).natDegree state.algebra)
    (factor_degrees_eq_public_full_run state)
    (total_classified state)
    (public_bucket_classified _ state.algebra)).symm

end Cryptopals.PolynomialEdfPublicInputBridge63
