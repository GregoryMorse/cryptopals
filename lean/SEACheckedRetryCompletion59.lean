import SEACheckedLeafEigenvalue59
import SEAElkiesCheckedAttemptSplit

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Deterministic completion of the literal signed retry for a genuine
rational cyclic kernel. Both children of every reached factor/sign split
return the same eigenvalue, so the host's set/Distinct aggregation succeeds.
There is no supplied no-failure, leaf-result or completed-scan premise. -/
namespace Cryptopals.SEACheckedRetryCompletion59

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesInstantiatedCallbacks SEAElkiesTotalCallbacks SEAElkiesPureGuards
open SEAElkiesSourceControlFlow SEAElkiesHostRetryReturn SEAElkiesReachedTrajectory
open SEAElkiesLeafTranscript SEAElkiesSourceReturnReceipt SEAElkiesSourceComparisonVisits
open SEAElkiesSignedScan SEAElkiesSignedScanLoop SEAElkiesHostMatchLoop
open SEACompletedScan59 SEACheckedNoFailure59 SEACheckedLeafEigenvalue59

set_option linter.style.haveILetI false in
theorem actual_checked_retry_completes (p d : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))]
    (a b : Int) {E : Type} [Field E] [IsAlgClosed E]
    [Algebra (ZMod p) E] [DecidableEq E] [CharP E p]
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (ctx : Context p E) (homEq : ctx.hom = algebraMap (ZMod p) E)
    (aEq : ctx.a = (a : ZMod p))
    (curveEq : ctx.curve = SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
    (positive : 0 < d) (odd : p%2=1) (distinct : (p : ZMod (2*d+1)) ≠ 0)
    (generator : (QuadraticTwistCount.shortCurve (a : E) (b : E)).Point)
    (order : addOrderOf generator = 2*d+1)
    (full : ctx.original.map (algebraMap (ZMod p) E) =
      SEAElkiesCyclicKernel.cyclicKernel WeierstrassCurve.Affine.Point.xCoord generator d)
    (low : List (ZMod p)) (nonempty : low ≠ []) (leading : low.getLast nonempty = 1)
    (encoding : SchoofTorsionRing.fromCoefficients (low.dropLast ++ [1]) = ctx.original)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component) (normalized : RootNormalized component) :
    ∃ scalar : Fin (2*d+1), 0 < scalar.val ∧
      sourceRetryTrace ctx.curve
        (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
          (fun child i => kernelCall p ctx.curve child ctx.a low nonempty i.val)
          (fun child pair => compare p ctx child pair) (fun child i => advance p ctx child i.val))
        component = some scalar.val ∧
      (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2*d+1)) =
        (scalar.val : ZMod (2*d+1)) + (p : ZMod (2*d+1)) / (scalar.val : ZMod (2*d+1)) := by
  haveI : (QuadraticTwistCount.shortCurve (a : E) (b : E)).IsElliptic := by
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  have shape := SEAElkiesSignedScanKernelWitness.full_kernel_supplies_scan p d a b generator ctx.original full
  obtain ⟨scalar,scalarPositive,eigen,everyEigen⟩ :=
    SEAElkiesSignedKernel.checked_kernel_has_signed_eigenvalue p a b generator d positive order
      ctx.original shape.1 shape.2.1 shape.2.2
  refine ⟨scalar,scalarPositive,?_,?_⟩
  · rw [source_retry_trace_eq]
    apply SchoofRetryController.retryTrace_eq_of_invariant ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child i => kernelCall p ctx.curve child ctx.a low nonempty i.val)
        (fun child pair => compare p ctx child pair) (fun child i => advance p ctx child i.val))
      (fun child => Valid ctx.original ctx.curve child ∧ RootNormalized child) scalar.val
      ?_ ?_ ?_ component ⟨valid,normalized⟩
    · intro child children ready split
      obtain ⟨preserved,leftNormalized,rightNormalized⟩ :=
        SEAElkiesCheckedAttemptSplit.attempt_split_preserved p ctx d low nonempty
          child ready.1 ready.2 children split
      exact ⟨⟨preserved.1,leftNormalized⟩,⟨preserved.2.1,rightNormalized⟩⟩
    · intro child ready
      exact actual_checked_attempt_ne_failed p d a b ctx homEq aEq curveEq positive odd distinct
        generator order full low nonempty leading encoding child ready.1 ready.2
    · intro child returned ready finished
      have successful := (attempt_result_iff ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun next i => kernelCall p ctx.curve next ctx.a low nonempty i.val)
        (fun next pair => compare p ctx next pair) (fun next i => advance p ctx next i.val)
        child returned).mp finished
      obtain ⟨entries,scanned⟩ := run_success_scan d _ _ _ _ _ returned successful
      have count := attempt_return_receipt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun next i => kernelCall p ctx.curve next ctx.a low nonempty i.val)
        (fun next pair => compare p ctx next pair) (fun next i => advance p ctx next i.val)
        child returned finished
      have selected : sourceResult d (fun pair => observedBool (compare p ctx child pair)) = some returned := by
        rw [← source_count_result_eq]
        exact count
      exact completed_scalar_eq_common_eigenvalue p d a b ctx homEq aEq curveEq odd generator order full
        scalar everyEigen low nonempty leading child ready.1 ready.2 entries scanned returned selected
  · have trace := SEAElkiesEigenvalue.short_curve_trace_from_signed_eigenvalue p (2*d+1) a b
      generator (scalar.val : Int) order (by simpa only [natCast_zsmul] using eigen) distinct
    simpa only [Int.cast_natCast] using trace

end Cryptopals.SEACheckedRetryCompletion59
