import SEAElkiesReachedAddStepDecision
import SEAElkiesCheckedAdvance

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! A normal return of the reached cache-threaded Jacobian adder has
exactly one checked source addition branch. Cache erasure preserves the
whole branch choice, and each visited zero call supplies its own checked
zero-or-unit decision. -/
namespace Cryptopals.SEAElkiesReachedAddSuccessTrace

open Polynomial SchoofTorsionRing SchoofPairProjective SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedTrajectory SEAElkiesReachedAddOperand
open SEAElkiesReachedAddCacheFlow SEAElkiesReachedAddStepDecision
open SEAElkiesCheckedAdvance SEAElkiesSourceBranchTrace
open SEAElkiesLeafTranscript SEAElkiesIncrementalBaseChange

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

theorem stateless_add_trace (p : Nat) [Fact (Nat.Prime p)]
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
    (a : ZMod p) (steps : Nat) (stage : SchoofIntegerZeroCacheAdd.Stage)
    (returned : statelessAdd p component curve arrays model a steps =
      .ok stage) :
    AddTrace component.modulus curve
      (qincrement component.modulus curve a
        (componentBase component) steps)
      (componentBase component) := by
  have path := SchoofIntegerZeroCacheAdd.stateless_success_trace p
    arrays.initial (fun value => model.norm value.constant value.timesY)
    (reachedCoordinate p component curve a steps .leftZ)
    (reachedCoordinate p component curve a steps .rightZ)
    (reachedCoordinate p component curve a steps .crossX)
    (reachedCoordinate p component curve a steps .crossY)
    (reachedCoordinate p component curve a steps .leftY)
    stage (by simpa only [statelessAdd] using returned)
  cases path with
  | left h =>
      exact .leftInfinity (reached_stateless_decision p hom original curve
        component valid normalized arrays model originalSquarefree
        twoNonzero inverseF quotientF cubicCertificate a steps .leftZ true h)
  | right left right =>
      exact .rightInfinity
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .leftZ false left)
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .rightZ true right)
  | distinct left right cross =>
      exact .distinct
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .leftZ false left)
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .rightZ false right)
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .crossX false cross)
  | opposite left right cross vertical =>
      exact .opposite
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .leftZ false left)
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .rightZ false right)
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .crossX true cross)
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .crossY false vertical)
  | doubling bit left right cross vertical y =>
      exact .doubling
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .leftZ false left)
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .rightZ false right)
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .crossX true cross)
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .crossY true vertical)
        bit
        (reached_stateless_decision p hom original curve component valid
          normalized arrays model originalSquarefree twoNonzero inverseF
          quotientF cubicCertificate a steps .leftY bit y)

theorem cached_add_trace (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache finalCache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat) (stage : SchoofIntegerZeroCacheAdd.Stage)
    (returned : cachedAdd p component curve arrays model cache a steps =
      .ok (stage, finalCache)) :
    AddTrace component.modulus curve
      (qincrement component.modulus curve a
        (componentBase component) steps)
      (componentBase component) := by
  have erased := cachedAdd_erased p component curve arrays model cache
    a steps
  rw [returned] at erased
  have stateless : statelessAdd p component curve arrays model a steps =
      .ok stage := by
    simpa [Except.map] using erased.symm
  exact stateless_add_trace p hom original curve component valid normalized
    arrays model originalSquarefree twoNonzero inverseF quotientF
    cubicCertificate a steps stage stateless

theorem checked_advance_trace (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat)
    (returned : checkedAdvance p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero
      inverseF quotientF cubicCertificate a steps = .ok ()) :
    AddTrace component.modulus curve
      (qincrement component.modulus curve a
        (componentBase component) steps)
      (componentBase component) := by
  obtain ⟨stage, finalCache, successful⟩ :=
    checkedAdvance_ok_source p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero
      inverseF quotientF cubicCertificate a steps returned
  exact cached_add_trace p hom original curve component valid normalized
    arrays model originalSquarefree cache finalCache twoNonzero
    inverseF quotientF cubicCertificate a steps stage successful

end Cryptopals.SEAElkiesReachedAddSuccessTrace
