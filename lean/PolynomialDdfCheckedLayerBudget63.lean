import PolynomialSquareFreeOrderBridge63
import PolynomialDdfDegreeBudget63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialDdfCheckedLayerBudget63

open GF128WordPolynomial GF128WordSquareFree
open SquareFreeSource63 PolynomialSquareFreeRootTrace63
open PolynomialSquareFreeOrderBridge63
open PolynomialDdfDegreeBudget63

abbrev Layers (input : Input) :=
  (tracedRunWithRoot input).1.entries

/-- The checked trace's unsorted layers satisfy every source-layer
precondition used by the cached DDF degree budget. -/
theorem traced_good (input : Input) :
    ∀ entry ∈ Layers input, Good entry := by
  intro entry member
  exact run_good input entry
    ((checked_layers_perm_source input).mem_iff.mp member)

theorem traced_weight_eq_degree (input : Input) :
    SquareFreeDegreeBudget63.weight (Layers input) =
      (denote input.value).natDegree := by
  have accepted := checked_eq_root_trace_entries input
  have quality := squareFreeCheckedCertified_sound input.value input.nonempty
    input.monic (Layers input) accepted
  rw [SquareFreeDegreeBudget63.weight_eq_product_degree
    (Layers input) (traced_good input), quality.1]

def tracedRounds (input : Input) : Nat :=
  roundSum (Layers input) (traced_good input)

def tracedBuckets (input : Input) : Nat :=
  bucketSum (Layers input) (traced_good input)

def tracedBucketDegree (input : Input) : Nat :=
  bucketDegreeSum (Layers input) (traced_good input)

def tracedBucketDegreeSquares (input : Input) : Nat :=
  bucketDegreeSquareSum (Layers input) (traced_good input)

theorem traced_rounds_le_degree (input : Input) :
    tracedRounds input ≤ (denote input.value).natDegree := by
  have bound := round_sum_le_weight (Layers input) (traced_good input)
  rw [traced_weight_eq_degree input] at bound
  exact bound

theorem traced_buckets_le_twice_degree (input : Input) :
    tracedBuckets input ≤ 2 * (denote input.value).natDegree := by
  have bound := bucket_sum_le_twice_weight (Layers input) (traced_good input)
  rw [traced_weight_eq_degree input] at bound
  exact bound

theorem traced_bucket_degree_le_degree (input : Input) :
    tracedBucketDegree input ≤ (denote input.value).natDegree := by
  have bound := bucket_degree_sum_le_weight (Layers input) (traced_good input)
  rw [traced_weight_eq_degree input] at bound
  exact bound

theorem traced_bucket_degree_squares_le_square (input : Input) :
    tracedBucketDegreeSquares input ≤ (denote input.value).natDegree ^ 2 := by
  have squared := bucket_degree_square_sum_le
    (Layers input) (traced_good input)
  have degree := traced_bucket_degree_le_degree input
  change tracedBucketDegreeSquares input ≤
    (tracedBucketDegree input) ^ 2 at squared
  nlinarith

end Cryptopals.PolynomialDdfCheckedLayerBudget63
