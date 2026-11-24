import GF128WordEDF

set_option autoImplicit false

/-! Structural finite-work boundary for the executable equal-degree splitter.
The theorem counts output leaves; a separate theorem is needed for field
operations performed within each tested split. -/
namespace Cryptopals.PolynomialEDFTreeBound63

open GF128WordPolynomial GF128WordDivision

theorem scan_order_length_le (size : Nat) :
    (GF128WordEDF.scanOrder size).length ≤ 128 * size := by
  have flatLength (values : List Nat) :
      (values.flatMap fun power =>
        (List.finRange 128).reverse.map fun bit => (power, bit)).length =
        values.length * 128 := by
    induction values with
    | nil => simp
    | cons value rest inductionHypothesis =>
        simp only [List.flatMap_cons, List.length_append, List.length_map,
          List.length_reverse, List.length_finRange, inductionHypothesis,
          List.length_cons, Nat.add_mul, Nat.one_mul]
        omega
  have filteredLength : ((List.range size).filter (0 < ·)).length ≤ size := by
    simpa using (List.length_filter_le (0 < ·) (List.range size))
  unfold GF128WordEDF.scanOrder
  rw [flatLength]
  omega

theorem leaves_le_two_pow (fuel : Nat) (state : GF128WordEDF.EDFBucket) :
    (GF128WordEDF.edfRun fuel state).length ≤ 2 ^ fuel := by
  induction fuel generalizing state with
  | zero => simp [GF128WordEDF.edfRun]
  | succ fuel inductionHypothesis =>
      unfold GF128WordEDF.edfRun
      split
      · simp
        exact Nat.one_le_two_pow
      · rename_i power bit found
        let children := GF128WordEDF.EDFBucket.traceChildren state power bit
          (GF128WordEDF.firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
        have left := inductionHypothesis children.1
        have right := inductionHypothesis children.2
        simpa only [List.length_append, pow_succ] using
          (show (GF128WordEDF.edfRun fuel children.1).length +
              (GF128WordEDF.edfRun fuel children.2).length ≤
              2 ^ fuel * 2 by omega)

/-- Every returned leaf has positive degree, and each split preserves the
    sum of child degrees. Thus the executable recursion has at most as many
    leaves as the input polynomial's degree, regardless of its fuel. -/
theorem leaves_le_degree (fuel : Nat) (state : GF128WordEDF.EDFBucket) :
    (GF128WordEDF.edfRun fuel state).length ≤
      (denote state.value).natDegree := by
  induction fuel generalizing state with
  | zero =>
      simp [GF128WordEDF.edfRun]
      have positive := state.positiveDegree
      omega
  | succ fuel inductionHypothesis =>
      unfold GF128WordEDF.edfRun
      split
      · simp
        have positive := state.positiveDegree
        omega
      · rename_i power bit found
        let children := GF128WordEDF.EDFBucket.traceChildren state power bit
          (GF128WordEDF.firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
        have valid := GF128WordEDF.EDFBucket.traceChildren_spec state power bit
          (GF128WordEDF.firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
        have leftNonzero : denote children.1.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.1.nonempty
        have rightNonzero : denote children.2.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.2.nonempty
        have degreeSum : (denote state.value).natDegree =
            (denote children.1.value).natDegree +
              (denote children.2.value).natDegree := by
          rw [← valid.2.1]
          exact Polynomial.natDegree_mul leftNonzero rightNonzero
        have left := inductionHypothesis children.1
        have right := inductionHypothesis children.2
        simpa only [List.length_append] using
          (show (GF128WordEDF.edfRun fuel children.1).length +
              (GF128WordEDF.edfRun fuel children.2).length ≤
              (denote state.value).natDegree by omega)

end Cryptopals.PolynomialEDFTreeBound63
