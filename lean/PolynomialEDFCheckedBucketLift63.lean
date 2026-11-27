import PolynomialEDFCheckedAggregateBudget63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialEDFCheckedBucketLift63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree GF128WordEDF
open DdfCachedLoop63
open PolynomialEDFCheckedAggregateBudget63

private theorem canonical_unit_of_denote_one (value : List GF128WordPolynomial.Word)
    (one : denote value = 1) : trimWords value = [1] := by
  have nonempty : trimWords value ≠ [] :=
    trimWords_nonempty_of_denote_nonzero value (by rw [one]; exact one_ne_zero)
  have length : (trimWords value).length = 1 := by
    have lengthEq := canonical_length_eq_degree_add_one value nonempty
    rw [denote_trimWords, one] at lengthEq
    simpa using lengthEq
  have trimmedOne : denote (trimWords value) = 1 := by
    rw [denote_trimWords, one]
  cases actual : trimWords value with
  | nil => exact False.elim (nonempty actual)
  | cons head tail =>
      cases tail with
      | nil =>
          have encodedOne : GF128Rabin.wordToField head = 1 := by
            have equation : denote [head] = 1 := by simpa [actual] using trimmedOne
            have evaluated := congrArg (Polynomial.eval (0 : GF128WordPolynomial.Field)) equation
            simpa [denote] using evaluated
          have headOne : head = 1 := GF128Rabin.wordToField_injective
            (encodedOne.trans GF128Rabin.wordToField_one.symm)
          simp [headOne]
      | cons second rest => simp [actual] at length

/-- Every classified cached-DDF entry carries exactly the EDF invariant. -/
noncomputable def classifiedBucket (entry : DdfCachedLoop63.Entry)
    (classified : DdfCachedLoop63.Classified entry) : EDFBucket := by
  obtain ⟨monic, squarefree, canonical, nonunit, positive, irreducibleDegree⟩ := classified
  have nonempty : trimWords entry.1 ≠ [] :=
    trimWords_nonempty_of_denote_nonzero entry.1 monic.ne_zero
  have polynomialNonunit : denote entry.1 ≠ 1 := by
    intro one
    exact nonunit (canonical.symm.trans (canonical_unit_of_denote_one entry.1 one))
  exact {
    value := entry.1
    degree := entry.2
    nonempty := nonempty
    canonical := canonical
    monic := monic
    squarefree := squarefree
    degreePositive := positive
    positiveDegree := monic.natDegree_pos.mpr polynomialNonunit
    irreducibleDegree := irreducibleDegree }

theorem classified_bucket_degree (entry : DdfCachedLoop63.Entry)
    (classified : DdfCachedLoop63.Classified entry) :
    (denote (classifiedBucket entry classified).value).natDegree = entry.1.length - 1 := by
  have monic := classified.1
  have canonical := classified.2.2.1
  have nonempty : trimWords entry.1 ≠ [] :=
    trimWords_nonempty_of_denote_nonzero entry.1 monic.ne_zero
  have lengthEq := canonical_length_eq_degree_add_one entry.1 nonempty
  rw [canonical] at lengthEq
  simp only [classifiedBucket]
  omega

noncomputable def liftEntries : (entries : List DdfCachedLoop63.Entry) →
    (∀ entry ∈ entries, DdfCachedLoop63.Classified entry) → List EDFBucket
  | [], _ => []
  | entry :: rest, all =>
      classifiedBucket entry (all entry List.mem_cons_self) ::
        liftEntries rest (fun later member => all later (List.mem_cons_of_mem _ member))

theorem lift_entries_degree (entries : List DdfCachedLoop63.Entry)
    (all : ∀ entry ∈ entries, DdfCachedLoop63.Classified entry) :
    bucketDegreeSum (liftEntries entries all) =
      PolynomialDdfDegreeBudget63.degreeWeight entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      have head := classified_bucket_degree entry (all entry List.mem_cons_self)
      have tail := ih (fun later member => all later (List.mem_cons_of_mem _ member))
      change (denote (classifiedBucket entry (all entry List.mem_cons_self)).value).natDegree +
          bucketDegreeSum (liftEntries rest
            (fun later member => all later (List.mem_cons_of_mem _ member))) =
          entry.1.length - 1 + PolynomialDdfDegreeBudget63.degreeWeight rest
      rw [head, tail]

theorem bucket_degree_sum_append (left right : List EDFBucket) :
    bucketDegreeSum (left ++ right) = bucketDegreeSum left + bucketDegreeSum right := by
  induction left with
  | nil => simp [bucketDegreeSum]
  | cons bucket rest ih =>
      simp only [List.cons_append, bucketDegreeSum, ih]
      omega

noncomputable def liftLayers : (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → List EDFBucket
  | [], _ => []
  | entry :: rest, good =>
      liftEntries (factorDegrees (PolynomialDdfDegreeBudget63.stateFor entry
        (good entry List.mem_cons_self)))
        (total_classified _) ++
        liftLayers rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem lift_layers_degree (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    bucketDegreeSum (liftLayers entries good) =
      PolynomialDdfDegreeBudget63.bucketDegreeSum entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have firstDegree := lift_entries_degree
        (factorDegrees (PolynomialDdfDegreeBudget63.stateFor entry first))
        (total_classified _)
      have laterDegree := ih later
      simp only [liftLayers, bucket_degree_sum_append,
        PolynomialDdfDegreeBudget63.bucketDegreeSum]
      rw [firstDegree, laterDegree]

noncomputable def checkedBuckets (input : SquareFreeSource63.Input) : List EDFBucket :=
  liftLayers (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)

theorem checked_buckets_degree_eq (input : SquareFreeSource63.Input) :
    bucketDegreeSum (checkedBuckets input) =
      PolynomialDdfCheckedLayerBudget63.tracedBucketDegree input := by
  exact lift_layers_degree _ _

/-- The covered EDF tree cost is bounded for the actual cached-DDF buckets
    constructed from the checked square-free trace. -/
theorem checked_buckets_work_le (input : SquareFreeSource63.Input) :
    coveredTreeWork (checkedBuckets input) ≤
      2 * PolynomialEDFCoveredTotalWork63.coveredEDFNodeWorkCap
        (denote input.value).natDegree * (denote input.value).natDegree := by
  exact covered_tree_work_le_checked_trace input (checkedBuckets input)
    (checked_buckets_degree_eq input)

end Cryptopals.PolynomialEDFCheckedBucketLift63
