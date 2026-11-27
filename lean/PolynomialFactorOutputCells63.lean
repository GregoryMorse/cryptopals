import PolynomialFactorOutputLength63
import PolynomialFactorCachedDdfCovered63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialFactorOutputCells63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open PolynomialEdfPublicLeavesBridge63 PolynomialEdfPublicFactorLeaves63
open PolynomialEDFCheckedAggregateBudget63 PolynomialEDFCheckedBucketLift63
open PolynomialFactorOutputLength63

/-- Linked-list cells copied by the `++` that concatenates each EDF bucket's
    leaves into the ordered DDF/EDF output. -/
noncomputable def edfLeavesAppendCells : List EDFBucket → Nat
  | [] => 0
  | bucket :: rest =>
      (edfRun (denote bucket.value).natDegree bucket).length +
        edfLeavesAppendCells rest

theorem edf_leaves_append_cells_eq_length (buckets : List EDFBucket) :
    edfLeavesAppendCells buckets = (edfLeaves buckets).length := by
  induction buckets with
  | nil => rfl
  | cons bucket rest ih =>
      simp only [edfLeavesAppendCells, edfLeaves, List.length_append, ih]

/-- Each square-free layer maps its leaves to multiplicity pairs and then
    copies that mapped left list once more in the outer append. -/
noncomputable def cachedLayerOutputCells :
    (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      let state := PolynomialDdfDegreeBudget63.stateFor entry
        (good entry List.mem_cons_self)
      2 * (edfLeaves (liftEntries (DdfCachedLoop63.factorDegrees state)
        (DdfCachedLoop63.total_classified state))).length +
        cachedLayerOutputCells rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem cached_layer_output_cells_eq_twice_length
    (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    cachedLayerOutputCells entries good =
      2 * (cachedLayerLeaves entries good).length := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have tail := ih later
      change 2 * (edfLeaves (liftEntries
          (DdfCachedLoop63.factorDegrees
            (PolynomialDdfDegreeBudget63.stateFor entry first))
          (DdfCachedLoop63.total_classified _))).length +
          cachedLayerOutputCells rest later =
        2 * ((edfLeaves (liftEntries
          (DdfCachedLoop63.factorDegrees
            (PolynomialDdfDegreeBudget63.stateFor entry first))
          (DdfCachedLoop63.total_classified _))).map
            (fun leaf => (leaf, entry.2)) ++
          cachedLayerLeaves rest later).length
      simp only [List.length_append, List.length_map]
      omega

noncomputable def checkedOutputCells (input : SquareFreeSource63.Input) : Nat :=
  edfLeavesAppendCells (checkedBuckets input) +
    cachedLayerOutputCells (PolynomialDdfCheckedLayerBudget63.Layers input)
      (PolynomialDdfCheckedLayerBudget63.traced_good input)

theorem checked_output_cells_le (input : SquareFreeSource63.Input) :
    checkedOutputCells input ≤ 3 * (denote input.value).natDegree := by
  have bucketDegree := PolynomialDdfCheckedLayerBudget63.traced_bucket_degree_le_degree input
  rw [← checked_buckets_degree_eq input] at bucketDegree
  have leaves := edf_leaves_length_le_degree_sum (checkedBuckets input)
  have bucketCells : edfLeavesAppendCells (checkedBuckets input) ≤
      (denote input.value).natDegree := by
    rw [edf_leaves_append_cells_eq_length]
    exact leaves.trans bucketDegree
  have outputLength := checked_cached_leaves_length_le input
  have layerCells : cachedLayerOutputCells
      (PolynomialDdfCheckedLayerBudget63.Layers input)
      (PolynomialDdfCheckedLayerBudget63.traced_good input) ≤
      2 * (denote input.value).natDegree := by
    rw [cached_layer_output_cells_eq_twice_length]
    exact Nat.mul_le_mul_left 2 outputLength
  unfold checkedOutputCells
  omega

noncomputable def factorWordsOutputCells (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  checkedOutputCells (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)

theorem factor_words_output_cells_le (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    factorWordsOutputCells value nonempty ≤ 3 * (denote value).natDegree := by
  have bound := checked_output_cells_le
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty] at bound
  exact bound

/-- Add the now bounded output mapping and append charges to the existing
    cached-route covered-work sum, while keeping the remaining work explicit. -/
noncomputable def coveredCachedFactorWithOutput (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  PolynomialFactorCachedDdfCovered63.coveredCachedFactorCharge value nonempty +
    factorWordsOutputCells value nonempty

theorem covered_cached_factor_with_output_le
    (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    coveredCachedFactorWithOutput value nonempty ≤
      PolynomialFactorCoveredComponents63.coveredFactorComponentsCap
        value.length (denote value).natDegree +
      PolynomialFactorCachedDdfCovered63.cachedDdfCoveredCap
        (denote value).natDegree +
      3 * (denote value).natDegree := by
  exact Nat.add_le_add
    (PolynomialFactorCachedDdfCovered63.covered_cached_factor_charge_le value nonempty)
    (factor_words_output_cells_le value nonempty)

end Cryptopals.PolynomialFactorOutputCells63
