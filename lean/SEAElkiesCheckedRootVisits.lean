import SEAElkiesAcceptedCheckedLeafTranscript
import SEAElkiesCheckedAttemptSplit
import SEAElkiesRetryInvariantCoverage

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! The checked accepted retry transports finite leaf transcripts over
both children of every factor/sign split. Thus every compatible root
above the original kernel has the full incremental kernel visits. -/
namespace Cryptopals.SEAElkiesCheckedRootVisits

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesReachedTrajectory SEAElkiesSourceControlFlow
open SEAElkiesHostRetryReturn SEAElkiesPureGuards
open SEAElkiesTotalCallbacks SEAElkiesInstantiatedCallbacks
open SEAElkiesCheckedAttemptSplit SEAElkiesRetryInvariantCoverage
open SEAElkiesAcceptedCheckedLeafTranscript
open SEAElkiesLeafTranscript SEAElkiesBaseFieldAcceptance

theorem accepted_root_visits (p : Nat) [Fact (Nat.Prime p)]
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
      component = some residue)
    (x y : K)
    (compatible : component.compatibleOver ctx.hom ctx.curve x y) :
    IncrementalVisits ctx.hom ctx.a b kernelLow.dropLast.reverse
      d x y := by
  apply successful_property_over_valid ctx.hom ctx.original ctx.curve
    (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
      (fun child index => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty index.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child index => advance p ctx child index.val))
    ?_ (fun x y => IncrementalVisits ctx.hom ctx.a b
      kernelLow.dropLast.reverse d x y) ?_
    component valid normalized residue accepted x y compatible
  · intro child children childValid childNormalized returned
    exact attempt_split_preserved p ctx d kernelLow nonempty child
      childValid childNormalized children returned
  · intro child answer childValid childNormalized returned rootY rootValue
        childCompatible
    have transcript := result_leaf_transcript p ctx b curveEq d
      kernelLow nonempty leadingOne child childValid childNormalized
      answer returned
    apply visits_of_leaf_transcript ctx.hom ctx.a b child d
      kernelLow.dropLast.reverse transcript.toLeaf rootY rootValue
    simpa only [curveEq] using childCompatible

end Cryptopals.SEAElkiesCheckedRootVisits
