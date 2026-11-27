import PolynomialEdfPublicFactorLeaves63
import PolynomialEDFCheckedBucketLift63
import PolynomialEDFTreeBound63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialFactorOutputLength63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open PolynomialEdfPublicLeavesBridge63 PolynomialEdfPublicFactorLeaves63
open PolynomialEDFCheckedAggregateBudget63 PolynomialEDFCheckedBucketLift63

/-- A certified bucket list yields no more irreducible leaves than the sum
    of its polynomial degrees. -/
theorem edf_leaves_length_le_degree_sum (buckets : List EDFBucket) :
    (edfLeaves buckets).length ≤ bucketDegreeSum buckets := by
  induction buckets with
  | nil => rfl
  | cons bucket rest ih =>
      have head := PolynomialEDFTreeBound63.leaves_le_degree
        (denote bucket.value).natDegree bucket
      simp only [edfLeaves, List.length_append, bucketDegreeSum]
      omega

/-- Multiplicity tagging preserves leaf count and list concatenation
    agrees with the bucket-list concatenation proved earlier. -/
theorem cached_layer_leaves_length_eq (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (cachedLayerLeaves entries good).length =
      (edfLeaves (liftLayers entries good)).length := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have tail := ih later
      change ((edfLeaves (liftEntries
          (DdfCachedLoop63.factorDegrees
            (PolynomialDdfDegreeBudget63.stateFor entry first))
          (DdfCachedLoop63.total_classified _))).map
          (fun leaf => (leaf, entry.2)) ++ cachedLayerLeaves rest later).length =
        (edfLeaves (liftEntries
          (DdfCachedLoop63.factorDegrees
            (PolynomialDdfDegreeBudget63.stateFor entry first))
          (DdfCachedLoop63.total_classified _) ++ liftLayers rest later)).length
      rw [edf_leaves_append]
      simp only [List.length_append, List.length_map]
      omega

theorem checked_cached_leaves_length_le (input : SquareFreeSource63.Input) :
    (cachedLayerLeaves (PolynomialDdfCheckedLayerBudget63.Layers input)
      (PolynomialDdfCheckedLayerBudget63.traced_good input)).length ≤
      (denote input.value).natDegree := by
  have same := cached_layer_leaves_length_eq
    (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  have leaves := edf_leaves_length_le_degree_sum (checkedBuckets input)
  have degree := PolynomialDdfCheckedLayerBudget63.traced_bucket_degree_le_degree input
  rw [← checked_buckets_degree_eq input] at degree
  rw [same]
  exact leaves.trans degree

/-- The executable public factorizer returns at most one irreducible entry
    per unit of input polynomial degree, including multiplicity tagging. -/
theorem factor_words_output_length_le_degree
    (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    (GF128WordFullFactorization.factorWords value nonempty).length ≤
      (denote value).natDegree := by
  rw [factor_words_eq_cached_leaves]
  have bound := checked_cached_leaves_length_le
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty] at bound
  exact bound

end Cryptopals.PolynomialFactorOutputLength63
