import PolynomialEDFCoveredTotalWork63
import PolynomialDdfCheckedLayerBudget63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFCheckedAggregateBudget63

open GF128WordEDF GF128WordPolynomial
open PolynomialEDFMonicTreeWork63 PolynomialEDFCoveredTotalWork63

/-- Sum the polynomial degrees of a list of certified EDF buckets. -/
noncomputable def bucketDegreeSum : List EDFBucket → Nat
  | [] => 0
  | bucket :: rest => (denote bucket.value).natDegree + bucketDegreeSum rest

/-- Charge each bucket for its complete, degree-fuel EDF recursion tree. -/
noncomputable def coveredTreeWork : List EDFBucket → Nat
  | [] => 0
  | bucket :: rest =>
      treeNodeCost coveredEDFNodeWork (denote bucket.value).natDegree bucket +
        coveredTreeWork rest

/-- A global degree budget also bounds the sum of all currently covered EDF
    tree charges. The result applies to any certified buckets, independently
    of how the distinct-degree source supplies them. -/
theorem covered_tree_work_le_degree_budget (buckets : List EDFBucket) (D : Nat)
    (budget : bucketDegreeSum buckets ≤ D) :
    coveredTreeWork buckets ≤
      coveredEDFNodeWorkCap D * (2 * bucketDegreeSum buckets) := by
  induction buckets with
  | nil => simp [coveredTreeWork, bucketDegreeSum]
  | cons bucket rest ih =>
      have headDegree : (denote bucket.value).natDegree ≤ D := by
        simp only [bucketDegreeSum] at budget
        omega
      have tailDegree : bucketDegreeSum rest ≤ D := by
        simp only [bucketDegreeSum] at budget
        omega
      have headWork :
          treeNodeCost coveredEDFNodeWork (denote bucket.value).natDegree bucket ≤
            coveredEDFNodeWorkCap D * (2 * (denote bucket.value).natDegree) := by
        calc
          _ ≤ coveredEDFNodeWorkCap (denote bucket.value).natDegree *
                (2 * (denote bucket.value).natDegree - 1) :=
            tree_covered_edf_node_work_le _ bucket
          _ ≤ coveredEDFNodeWorkCap D *
                (2 * (denote bucket.value).natDegree) :=
            Nat.mul_le_mul
              (covered_edf_node_work_cap_mono _ _ headDegree)
              (Nat.sub_le _ _)
      have tailWork := ih tailDegree
      calc
        coveredTreeWork (bucket :: rest) =
            treeNodeCost coveredEDFNodeWork (denote bucket.value).natDegree bucket +
              coveredTreeWork rest := rfl
        _ ≤ coveredEDFNodeWorkCap D * (2 * (denote bucket.value).natDegree) +
              coveredEDFNodeWorkCap D * (2 * bucketDegreeSum rest) :=
          Nat.add_le_add headWork tailWork
        _ = coveredEDFNodeWorkCap D * (2 * bucketDegreeSum (bucket :: rest)) := by
          simp only [bucketDegreeSum]
          ring

/-- The degree budget gives a closed expression for all covered EDF work. -/
theorem covered_tree_work_le_closed_budget (buckets : List EDFBucket) (D : Nat)
    (budget : bucketDegreeSum buckets ≤ D) :
    coveredTreeWork buckets ≤ 2 * coveredEDFNodeWorkCap D * D := by
  calc
    coveredTreeWork buckets ≤
        coveredEDFNodeWorkCap D * (2 * bucketDegreeSum buckets) :=
      covered_tree_work_le_degree_budget buckets D budget
    _ ≤ coveredEDFNodeWorkCap D * (2 * D) := by
      exact Nat.mul_le_mul_left _ (Nat.mul_le_mul_left 2 budget)
    _ = 2 * coveredEDFNodeWorkCap D * D := by ring

/-- Checked cached-DDF degree accounting transfers to any EDF bucket list
    whose total polynomial degree agrees with that trace. Establishing this
    agreement for the public factorization routine is a separate obligation. -/
theorem covered_tree_work_le_checked_trace
    (input : SquareFreeSource63.Input) (buckets : List EDFBucket)
    (degreeAgreement : bucketDegreeSum buckets =
      PolynomialDdfCheckedLayerBudget63.tracedBucketDegree input) :
    coveredTreeWork buckets ≤
      2 * coveredEDFNodeWorkCap (denote input.value).natDegree *
        (denote input.value).natDegree := by
  apply covered_tree_work_le_closed_budget
  rw [degreeAgreement]
  exact PolynomialDdfCheckedLayerBudget63.traced_bucket_degree_le_degree input

end Cryptopals.PolynomialEDFCheckedAggregateBudget63
