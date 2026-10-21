import SEAElkiesReifiedZeroCall
import SEAElkiesReachedAddOperandReduced
import SEAElkiesReachedAddOperandProjected

set_option autoImplicit false

/-! A source-shaped zero call for each operand of a reached Jacobian
addition. All array bounds and signed-linear projection checks are supplied
by the actual incremental point trajectory, not by caller assumptions. -/
namespace Cryptopals.SEAElkiesReachedAddZeroCall

open Polynomial SchoofTorsionRing SchoofPairProjective SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedZeroOperands SEAElkiesReachedTrajectory
open SEAElkiesReachedArrayBounds SEAElkiesReachedAddOperand
open SEAElkiesReachedAddOperandReduced
open SEAElkiesReachedAddOperandProjected
open SEAElkiesReifiedZeroCall SEAElkiesSourceZeroCall
open SEAElkiesSourceBranchTrace SEAElkiesLeafTranscript
open SEAElkiesIncrementalBaseChange
open SEAElkiesReachedRootNormalization

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

noncomputable def reachedValue (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : (ZMod p)[X]) (a : ZMod p)
    (steps : Nat) (kind : Kind) : Pair (ZMod p)[X] :=
  operand component.modulus curve
    (qincrement component.modulus curve a (componentBase component) steps)
    (componentBase component) kind

noncomputable def reachedAddZeroCall (p : Nat) [Fact (Nat.Prime p)]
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
    (a : ZMod p) (steps : Nat) (kind : Kind) :
    Except (RuntimeSplit (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩) Bool :=
  let value := reachedValue p component curve a steps kind
  let reduced := reached_operand_reduced component valid.monic valid.positive
    rootNormalized curve a steps kind
  let projected := reached_operand_projected_condition p component
    curve a steps kind
  let bounds := reducedPair_array_bound p curve component arrays
    valid.monic value reduced
  sourceZeroCall p hom original arrays.initial
    (canonicalPair p value).constant (canonicalPair p value).timesY
    arrays.curveArray model component.yRoot
    (sourceParentValid p original curve component valid arrays)
    originalSquarefree arrays.modulusCanonical
    (canonicalPair_canonical p value).1
    (canonicalPair_canonical p value).2
    bounds.1 bounds.2 projected cache twoNonzero
    inverseF quotientF cubicCertificate

theorem reachedAddZeroCall_ok (p : Nat) [Fact (Nat.Prime p)]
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
    (a : ZMod p) (steps : Nat) (kind : Kind) (bit : Bool)
    (returned : reachedAddZeroCall p hom original curve component
      valid rootNormalized arrays model originalSquarefree cache
      twoNonzero inverseF quotientF cubicCertificate a steps kind = .ok bit) :
    ValueDecision component.modulus curve
      (reachedValue p component curve a steps kind) bit := by
  exact reifiedZeroCall_ok p hom original curve component valid arrays
    (reachedValue p component curve a steps kind)
    (reached_operand_reduced component valid.monic valid.positive
      rootNormalized curve a steps kind)
    model originalSquarefree
    (reached_operand_projected_condition p component curve a steps kind)
    cache twoNonzero inverseF quotientF cubicCertificate bit
    (by simpa only [reachedAddZeroCall] using returned)

theorem reachedAddZeroCall_error (p : Nat) [Fact (Nat.Prime p)]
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
    (children : RuntimeSplit (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩)
    (returned : reachedAddZeroCall p hom original curve component
      valid rootNormalized arrays model originalSquarefree cache
      twoNonzero inverseF quotientF cubicCertificate a steps kind =
        .error children) :
    SchoofIntegerSplitInvariant.Preserved original
      (poly p arrays.curveArray) (normalizeSplit children) ∧
    RootNormalized (normalizeSplit children).left ∧
      RootNormalized (normalizeSplit children).right := by
  exact reifiedZeroCall_error p hom original curve component valid arrays
    (reachedValue p component curve a steps kind)
    (reached_operand_reduced component valid.monic valid.positive
      rootNormalized curve a steps kind)
    model originalSquarefree
    (reached_operand_projected_condition p component curve a steps kind)
    cache twoNonzero inverseF quotientF cubicCertificate children
    (by simpa only [reachedAddZeroCall] using returned)

end Cryptopals.SEAElkiesReachedAddZeroCall
