import PolynomialEdfPublicInputBridge63

set_option autoImplicit false

namespace Cryptopals.PolynomialEdfPublicLeavesBridge63

open GF128WordPolynomial GF128WordFrobenius GF128WordEDF
open GF128WordFactorization DdfCachedLoop63
open PolynomialEdfPublicInputBridge63

/-- Execute EDF on an ordered list of certified DDF input buckets. -/
noncomputable def edfLeaves : List EDFBucket → List EDFBucket
  | [] => []
  | bucket :: rest =>
      edfRun (denote bucket.value).natDegree bucket ++ edfLeaves rest

/-- The actual public DDF/EDF routine traverses exactly the certified
    bucket inputs identified by the public-input bridge. -/
theorem ddf_edf_run_eq_leaves (rounds : Nat) (state : DDFState) :
    ddfEdfRun rounds state = edfLeaves (publicInputs rounds state) := by
  induction rounds generalizing state with
  | zero => rfl
  | succ rounds ih =>
      by_cases unit : ddfBucket state = [1]
      · rw [ddfEdfRun, edf_bucket_run_unit state unit,
          public_inputs_unit rounds state unit]
        simp only [List.nil_append]
        exact ih (ddfStep state)
      · rw [ddfEdfRun, edf_bucket_run_nonunit state unit,
          public_inputs_nonunit rounds state unit]
        simp only [edfLeaves]
        rw [ih (ddfStep state)]

/-- Consequently, a complete public degree-budget run gives exactly the
    same ordered EDF leaves as the certified cached-DDF source buckets. -/
theorem ddf_edf_run_eq_cached_leaves (state : DdfCachedState63.State) :
    ddfEdfRun (denote state.algebra.current).natDegree state.algebra =
      edfLeaves (PolynomialEDFCheckedBucketLift63.liftEntries
        (factorDegrees state) (total_classified state)) := by
  rw [ddf_edf_run_eq_leaves, public_inputs_eq_cached]

theorem edf_leaves_append (left right : List EDFBucket) :
    edfLeaves (left ++ right) = edfLeaves left ++ edfLeaves right := by
  induction left with
  | nil => rfl
  | cons bucket rest ih =>
      simp only [List.cons_append, edfLeaves, ih, List.append_assoc]

end Cryptopals.PolynomialEdfPublicLeavesBridge63
