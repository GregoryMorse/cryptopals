import SEAElkiesAcceptedCheckedLeafTranscript
import SEAElkiesSourceRunVisits
import SEAElkiesSourceReturnBridge

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! A successful checked leaf visits both signs at every scalar. Its
comparison Booleans have source-shaped point-equality traces, and its
unique match-loop result is exactly the accepted retry residue. -/
namespace Cryptopals.SEAElkiesAcceptedCheckedComparison

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesSourceControlFlow SEAElkiesSourceComparisonVisits
open SEAElkiesHostRetryReturn SEAElkiesPureGuards
open SEAElkiesTotalCallbacks SEAElkiesInstantiatedCallbacks
open SEAElkiesReachedTrajectory SEAElkiesAcceptedCheckedLeafTranscript
open SEAElkiesLeafTranscript SEAElkiesSourceBranchTrace
open SEAElkiesSourceReturnReceipt

theorem result_comparison_trace (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [IsAlgClosed K]
    (ctx : Context p K) (d : Nat)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (residue : Nat)
    (returned : attempt ctx.curve d (orderCall ctx.curve)
      (prepare ctx.curve)
      (fun child index => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty index.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child index => advance p ctx child index.val) component =
        .result residue)
    (candidate : Fin d × Bool) :
    SEAElkiesSourceSamePointTrace.SameTrace component.modulus ctx.curve
      (SEAElkiesFrobeniusOperand.hostFrobenius ctx.python
        component.modulus ctx.curve p (componentBase component))
      (SEAElkiesCandidateOperand.signedRaw
        component.modulus ctx.curve ctx.a
        (componentBase component) candidate)
      (observedBool (compare p ctx component candidate)) := by
  obtain ⟨bit, called⟩ := attempt_result_visits ctx.curve d
    (orderCall ctx.curve) (prepare ctx.curve)
    (fun child index => kernelCall p ctx.curve child ctx.a
      kernelLow nonempty index.val)
    (fun child pair => compare p ctx child pair)
    (fun child index => advance p ctx child index.val)
    component residue returned candidate
  have trace := compare_ok_trace p ctx component valid normalized
    candidate bit called
  simpa [observedBool, called] using trace

theorem accepted_leaf_comparison_receipts (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [IsAlgClosed K]
    (ctx : Context p K) (b : ZMod p)
    (curveEq : ctx.curve = SchoofTorsionRing.cubic ctx.a b)
    (d : Nat) (kernelLow : List (ZMod p))
    (nonempty : kernelLow ≠ [])
    (leadingOne : kernelLow.getLast nonempty = 1)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (residue : Nat)
    (accepted : sourceRetryTrace ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      component = some residue) :
    ∃ leaf : RuntimeComponent (ZMod p),
      leaf.modulus ∣ component.modulus ∧
      Valid ctx.original ctx.curve leaf ∧ RootNormalized leaf ∧
      SourceLeafTranscript ctx.a b leaf d kernelLow.dropLast.reverse ∧
      SEAElkiesHostMatchLoop.sourceCountResult d
        (fun candidate => observedBool (compare p ctx leaf candidate)) =
          some residue ∧
      (∀ candidate : Fin d × Bool,
        SEAElkiesSourceSamePointTrace.SameTrace leaf.modulus ctx.curve
          (SEAElkiesFrobeniusOperand.hostFrobenius ctx.python
            leaf.modulus ctx.curve p (componentBase leaf))
          (SEAElkiesCandidateOperand.signedRaw
            leaf.modulus ctx.curve ctx.a (componentBase leaf) candidate)
          (observedBool (compare p ctx leaf candidate))) := by
  obtain ⟨leaf, returned, divides, leafValid, leafNormalized⟩ :=
    accepted_with_all_checked_callbacks p ctx d kernelLow nonempty
      component valid normalized residue accepted
  refine ⟨leaf, divides, leafValid, leafNormalized,
    result_leaf_transcript p ctx b curveEq d kernelLow nonempty
      leadingOne leaf leafValid leafNormalized residue returned, ?_, ?_⟩
  · exact attempt_return_receipt ctx.curve d
      (orderCall ctx.curve) (prepare ctx.curve)
      (fun child index => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty index.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child index => advance p ctx child index.val)
      leaf residue returned
  · intro candidate
    exact result_comparison_trace p ctx d kernelLow nonempty leaf
      leafValid leafNormalized residue returned candidate

end Cryptopals.SEAElkiesAcceptedCheckedComparison
