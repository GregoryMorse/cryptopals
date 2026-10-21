import SEAElkiesComponentCallbackData
import SEAElkiesCheckedSignedSame
import SEAElkiesCheckedAdvance

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! Construct the checked comparison and point-advance callbacks for
every valid normalized SEA child from the original cubic Bézout receipt.
Their arrays and Python/C# norm model are reified for that child; no
per-child inverse or source-array premise is left to the caller. -/
namespace Cryptopals.SEAElkiesInstantiatedCallbacks

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedTrajectory
open SEAElkiesComponentCallbackData
open SEAElkiesCheckedSignedSame SEAElkiesCheckedAdvance

structure Context (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [IsAlgClosed K] where
  hom : ZMod p →+* K
  original : Polynomial (ZMod p)
  curve : Polynomial (ZMod p)
  originalSquarefree : Squarefree original
  inverseF : Polynomial (ZMod p)
  originalQuotient : Polynomial (ZMod p)
  cubicCertificate : curve * inverseF =
    original * originalQuotient + 1
  twoNonzero : (2 : K) ≠ 0
  a : ZMod p
  python : Bool

noncomputable def localCompare (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    {d : Nat} (candidate : Fin d × Bool) :
    Except (RuntimeSplit ctx.curve component) Bool := by
  let arrays := reifyValidComponent p ctx.original ctx.curve
    component valid
  let model := hostModel p (arrays.initial, arrays.curveArray) ctx.python
  let cache := SchoofIntegerZeroCache.empty p arrays.initial
    (fun value => model.norm value.constant value.timesY)
  exact checkedSignedSame p ctx.hom ctx.original ctx.curve component valid
    normalized arrays model ctx.originalSquarefree cache ctx.twoNonzero
    ctx.inverseF
    (inheritedQuotient p ctx.original ctx.curve component valid
      ctx.originalQuotient)
    (source_arrays_cubic_certificate p ctx.original ctx.curve component
      valid arrays ctx.inverseF ctx.originalQuotient
      ctx.cubicCertificate)
    ctx.a ctx.python candidate

noncomputable def localAdvance (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    (steps : Nat) :
    Except (RuntimeSplit ctx.curve component) Unit := by
  let arrays := reifyValidComponent p ctx.original ctx.curve
    component valid
  let model := hostModel p (arrays.initial, arrays.curveArray) ctx.python
  let cache := SchoofIntegerZeroCache.empty p arrays.initial
    (fun value => model.norm value.constant value.timesY)
  exact checkedAdvance p ctx.hom ctx.original ctx.curve component valid
    normalized arrays model ctx.originalSquarefree cache ctx.twoNonzero
    ctx.inverseF
    (inheritedQuotient p ctx.original ctx.curve component valid
      ctx.originalQuotient)
    (source_arrays_cubic_certificate p ctx.original ctx.curve component
      valid arrays ctx.inverseF ctx.originalQuotient
      ctx.cubicCertificate)
    ctx.a steps

theorem localCompare_split_invariant (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    {d : Nat} (candidate : Fin d × Bool)
    (children : RuntimeSplit ctx.curve component)
    (returned : localCompare p ctx component valid normalized candidate =
      .error children) :
    SchoofIntegerSplitInvariant.Preserved ctx.original ctx.curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right := by
  let arrays := reifyValidComponent p ctx.original ctx.curve component valid
  let model := hostModel p (arrays.initial, arrays.curveArray) ctx.python
  let cache := SchoofIntegerZeroCache.empty p arrays.initial
    (fun value => model.norm value.constant value.timesY)
  exact checkedSignedSame_split_invariant p ctx.hom ctx.original ctx.curve
    component valid normalized arrays model ctx.originalSquarefree cache
    ctx.twoNonzero ctx.inverseF
    (inheritedQuotient p ctx.original ctx.curve component valid
      ctx.originalQuotient)
    (source_arrays_cubic_certificate p ctx.original ctx.curve component
      valid arrays ctx.inverseF ctx.originalQuotient
      ctx.cubicCertificate)
    ctx.a ctx.python candidate children returned

theorem localCompare_ok_trace (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    {d : Nat} (candidate : Fin d × Bool) (bit : Bool)
    (returned : localCompare p ctx component valid normalized candidate =
      .ok bit) :
    SEAElkiesSourceSamePointTrace.SameTrace component.modulus ctx.curve
      (SEAElkiesFrobeniusOperand.hostFrobenius ctx.python
        component.modulus ctx.curve p
        (SEAElkiesLeafTranscript.componentBase component))
      (SEAElkiesCandidateOperand.signedRaw
        component.modulus ctx.curve ctx.a
        (SEAElkiesLeafTranscript.componentBase component) candidate)
      bit := by
  let arrays := reifyValidComponent p ctx.original ctx.curve component valid
  let model := hostModel p (arrays.initial, arrays.curveArray) ctx.python
  let cache := SchoofIntegerZeroCache.empty p arrays.initial
    (fun value => model.norm value.constant value.timesY)
  exact checkedSignedSame_ok_trace p ctx.hom ctx.original ctx.curve
    component valid normalized arrays model ctx.originalSquarefree cache
    ctx.twoNonzero ctx.inverseF
    (inheritedQuotient p ctx.original ctx.curve component valid
      ctx.originalQuotient)
    (source_arrays_cubic_certificate p ctx.original ctx.curve component
      valid arrays ctx.inverseF ctx.originalQuotient
      ctx.cubicCertificate)
    ctx.a ctx.python candidate bit returned

theorem localAdvance_split_invariant (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    (steps : Nat) (children : RuntimeSplit ctx.curve component)
    (returned : localAdvance p ctx component valid normalized steps =
      .error children) :
    SchoofIntegerSplitInvariant.Preserved ctx.original ctx.curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right := by
  let arrays := reifyValidComponent p ctx.original ctx.curve component valid
  let model := hostModel p (arrays.initial, arrays.curveArray) ctx.python
  let cache := SchoofIntegerZeroCache.empty p arrays.initial
    (fun value => model.norm value.constant value.timesY)
  exact checkedAdvance_split_invariant p ctx.hom ctx.original ctx.curve
    component valid normalized arrays model ctx.originalSquarefree cache
    ctx.twoNonzero ctx.inverseF
    (inheritedQuotient p ctx.original ctx.curve component valid
      ctx.originalQuotient)
    (source_arrays_cubic_certificate p ctx.original ctx.curve component
      valid arrays ctx.inverseF ctx.originalQuotient
      ctx.cubicCertificate)
    ctx.a steps children returned

end Cryptopals.SEAElkiesInstantiatedCallbacks
