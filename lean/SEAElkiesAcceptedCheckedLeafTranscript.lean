import SEAElkiesReachedAddSuccessTrace
import SEAElkiesCheckedAdvanceVisits

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! Compose the checked successful-adder branches and monic-kernel
guards on the same valid normalized accepted retry leaf. -/
namespace Cryptopals.SEAElkiesAcceptedCheckedLeafTranscript

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesComponentCallbackData SEAElkiesInstantiatedCallbacks
open SEAElkiesReachedTrajectory SEAElkiesReachedAddSuccessTrace
open SEAElkiesTotalCallbacks SEAElkiesPureGuards
open SEAElkiesCheckedAdvanceVisits SEAElkiesCheckedKernelVisits
open SEAElkiesSourceControlFlow SEAElkiesHostRetryReturn
open SEAElkiesLeafTranscript SEAElkiesSourceBranchTrace
open SEAElkiesIncrementalBaseChange

theorem local_advance_trace (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (steps : Nat)
    (returned : localAdvance p ctx component valid normalized steps =
      .ok ()) :
    AddTrace component.modulus ctx.curve
      (qincrement component.modulus ctx.curve ctx.a
        (componentBase component) steps)
      (componentBase component) := by
  let arrays := reifyValidComponent p ctx.original ctx.curve component valid
  let model := hostModel p (arrays.initial, arrays.curveArray) ctx.python
  let cache := SchoofIntegerZeroCache.empty p arrays.initial
    (fun value => model.norm value.constant value.timesY)
  exact checked_advance_trace p ctx.hom ctx.original ctx.curve component
    valid normalized arrays model ctx.originalSquarefree cache
    ctx.twoNonzero ctx.inverseF
    (inheritedQuotient p ctx.original ctx.curve component valid
      ctx.originalQuotient)
    (source_arrays_cubic_certificate p ctx.original ctx.curve component
      valid arrays ctx.inverseF ctx.originalQuotient
      ctx.cubicCertificate)
    ctx.a steps returned

theorem advance_trace (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (steps : Nat)
    (returned : advance p ctx component steps = .ok ()) :
    AddTrace component.modulus ctx.curve
      (qincrement component.modulus ctx.curve ctx.a
        (componentBase component) steps)
      (componentBase component) := by
  rw [advance_on_valid p ctx component valid normalized steps] at returned
  exact local_advance_trace p ctx component valid normalized steps returned

theorem result_leaf_transcript (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) (b : ZMod p)
    (curveEq : ctx.curve = SchoofTorsionRing.cubic ctx.a b)
    (d : Nat) (kernelLow : List (ZMod p))
    (nonempty : kernelLow ≠ [])
    (leadingOne : kernelLow.getLast nonempty = 1)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (residue : Nat)
    (returned : attempt ctx.curve d (orderCall ctx.curve)
      (prepare ctx.curve)
      (fun child index => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty index.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child index => advance p ctx child index.val) component =
        .result residue) :
    SourceLeafTranscript ctx.a b component d
      kernelLow.dropLast.reverse := by
  constructor
  · intro steps bound
    have visited := attempt_result_advance ctx.curve d
      (orderCall ctx.curve) (prepare ctx.curve)
      (fun child next => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty next.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child next => advance p ctx child next.val)
      component residue returned ⟨steps, by omega⟩
      (nonfinal_mem_finRange_dropLast d steps bound)
    have trace := advance_trace p ctx component valid normalized
      steps visited
    rw [← curveEq]
    exact trace
  · intro index
    have passed := attempt_result_kernel ctx.curve d
      (orderCall ctx.curve) (prepare ctx.curve)
      (fun child next => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty next.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child next => advance p ctx child next.val)
      component residue returned index
    have guarded : kernelGuard p ctx.curve component ctx.a kernelLow
        nonempty index.val = true :=
      Except.ok.inj (by simpa only [kernelCall] using passed)
    have zero := (kernelGuard_iff_zero p ctx.curve component ctx.a kernelLow
      nonempty index.val).mp guarded
    rw [← curveEq]
    simpa only [leadingOne] using zero

theorem accepted_leaf_transcript (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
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
      SourceLeafTranscript ctx.a b leaf d kernelLow.dropLast.reverse := by
  obtain ⟨leaf, returned, divides, leafValid, leafNormalized⟩ :=
    accepted_with_all_checked_callbacks p ctx d kernelLow nonempty
      component valid normalized residue accepted
  exact ⟨leaf, divides, leafValid, leafNormalized,
    result_leaf_transcript p ctx b curveEq d kernelLow nonempty
      leadingOne leaf leafValid leafNormalized residue returned⟩

end Cryptopals.SEAElkiesAcceptedCheckedLeafTranscript
