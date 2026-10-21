import SEAElkiesReachedAddCacheFlow

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! Turn one successful cache-machine call at an actual reached adder
operand into the source-checked algebraic zero/unit decision. -/
namespace Cryptopals.SEAElkiesReachedAddStepDecision

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SchoofIntegerZeroTest SchoofIntegerZeroCacheRun
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedTrajectory SEAElkiesReachedAddOperand
open SEAElkiesReachedAddZeroCall SEAElkiesReachedAddCacheFlow
open SEAElkiesSourceBranchTrace

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

theorem reached_step_decision (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache updated : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat) (kind : Kind) (bit : Bool)
    (returned : step p arrays.initial
      (fun value => model.norm value.constant value.timesY) cache
      (reachedCoordinate p component curve a steps kind) =
        .ok (bit, updated)) :
    ValueDecision component.modulus curve
      (reachedValue p component curve a steps kind) bit := by
  have cached := step_ok_cachedZeroTest p arrays.initial
    (fun value => model.norm value.constant value.timesY)
    cache (reachedCoordinate p component curve a steps kind)
    bit updated returned
  have called : reachedAddZeroCall p hom original curve component
      valid normalized arrays model originalSquarefree cache
      twoNonzero inverseF quotientF cubicCertificate a steps kind =
        .ok bit := by
    simp [reachedAddZeroCall, SEAElkiesSourceZeroCall.sourceZeroCall,
      show cachedZeroTest p arrays.initial
        (fun value => model.norm value.constant value.timesY) cache
        (canonicalPair p (reachedValue p component curve a steps kind)) =
          some bit from cached]
  exact reachedAddZeroCall_ok p hom original curve component valid
    normalized arrays model originalSquarefree cache twoNonzero
    inverseF quotientF cubicCertificate a steps kind bit called

theorem reached_stateless_decision (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat) (kind : Kind) (bit : Bool)
    (returned : statelessStep p arrays.initial
      (fun value => model.norm value.constant value.timesY)
      (reachedCoordinate p component curve a steps kind) = .ok bit) :
    ValueDecision component.modulus curve
      (reachedValue p component curve a steps kind) bit := by
  let cache := SchoofIntegerZeroCache.empty p arrays.initial
    (fun value => model.norm value.constant value.timesY)
  obtain ⟨updated, stepped⟩ := statelessStep_ok_with_cache p
    arrays.initial (fun value => model.norm value.constant value.timesY)
    cache (reachedCoordinate p component curve a steps kind) bit returned
  exact reached_step_decision p hom original curve component valid
    normalized arrays model originalSquarefree cache updated twoNonzero
    inverseF quotientF cubicCertificate a steps kind bit stepped

end Cryptopals.SEAElkiesReachedAddStepDecision
