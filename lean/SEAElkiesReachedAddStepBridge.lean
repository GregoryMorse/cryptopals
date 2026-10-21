import SEAElkiesReachedAddZeroCall
import SEAElkiesSourceZeroStepBridge

set_option autoImplicit false

/-! A failed cache step on a reached addition operand enters the
checked source split and produces normalized valid children. -/
namespace Cryptopals.SEAElkiesReachedAddStepBridge

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SchoofIntegerZeroCacheRun
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedZeroOperands SEAElkiesReachedTrajectory
open SEAElkiesReachedArrayBounds SEAElkiesReachedAddOperand
open SEAElkiesReachedAddOperandReduced
open SEAElkiesReachedAddOperandProjected
open SEAElkiesReachedAddZeroCall
open SEAElkiesReifiedZeroCall
open SEAElkiesSourceZeroStepBridge
open SEAElkiesReachedRootNormalization

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

theorem reached_failed_step_checked_children
    (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (rootNormalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat) (kind : Kind)
    (failed : step p arrays.initial
      (fun value => model.norm value.constant value.timesY) cache
      (canonicalPair p (reachedValue p component curve a steps kind)) =
        .error
          (canonicalPair p (reachedValue p component curve a steps kind))) :
    ∃ children : RuntimeSplit (poly p arrays.curveArray)
        ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩,
      reachedAddZeroCall p hom original curve component valid
        rootNormalized arrays model originalSquarefree cache
        twoNonzero inverseF quotientF cubicCertificate a steps kind =
          .error children ∧
      SchoofIntegerSplitInvariant.Preserved original
        (poly p arrays.curveArray) (normalizeSplit children) ∧
      RootNormalized (normalizeSplit children).left ∧
        RootNormalized (normalizeSplit children).right := by
  let value := reachedValue p component curve a steps kind
  let reduced := reached_operand_reduced component valid.monic
    valid.positive rootNormalized curve a steps kind
  let projected := reached_operand_projected_condition p component
    curve a steps kind
  let bounds := reducedPair_array_bound p curve component arrays
    valid.monic value reduced
  obtain ⟨children, call, _⟩ := failed_step_enters_checked_split
    p hom original arrays.initial
    (canonicalPair p value).constant (canonicalPair p value).timesY
    arrays.curveArray model component.yRoot
    (sourceParentValid p original curve component valid arrays)
    originalSquarefree arrays.modulusCanonical
    (canonicalPair_canonical p value).1
    (canonicalPair_canonical p value).2
    bounds.1 bounds.2 projected cache twoNonzero
    inverseF quotientF cubicCertificate failed
  have reached : reachedAddZeroCall p hom original curve component
      valid rootNormalized arrays model originalSquarefree cache
      twoNonzero inverseF quotientF cubicCertificate a steps kind =
        .error children := by
    simpa only [reachedAddZeroCall] using call
  obtain ⟨preserved, left, right⟩ := reachedAddZeroCall_error
    p hom original curve component valid rootNormalized arrays model
    originalSquarefree cache twoNonzero inverseF quotientF
    cubicCertificate a steps kind children reached
  exact ⟨children, reached, preserved, left, right⟩

end Cryptopals.SEAElkiesReachedAddStepBridge
