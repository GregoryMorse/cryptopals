import SEAElkiesSourceZeroCall
import SEAElkiesReachedNormalizedValid

set_option autoImplicit false

/-! Transport the array-level source zero-test result back to the exact
reached polynomial-pair operand represented by those canonical arrays. -/
namespace Cryptopals.SEAElkiesReifiedZeroCall

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedZeroOperands SEAElkiesReachedArrayBounds
open SEAElkiesSourceZeroCall SEAElkiesSourceBranchTrace
open SEAElkiesReachedRootNormalization SEAElkiesReachedNormalizedValid
open SEAElkiesReachedTrajectory

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

theorem sourceParentValid (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component) :
    Valid original (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩ := by
  simpa only [arrays.curveCorrect, arrays.modulusCorrect] using valid

theorem reifiedZeroCall_ok (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (operand : Pair (Polynomial (ZMod p)))
    (reduced : ReducedPair component.modulus operand)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (projected : ∀ root, component.yRoot = some root →
      (canonicalPair p operand).timesY = [])
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (bit : Bool)
    (returned : sourceZeroCall p hom original arrays.initial
      (canonicalPair p operand).constant
      (canonicalPair p operand).timesY arrays.curveArray model
      component.yRoot (sourceParentValid p original curve component valid arrays)
      originalSquarefree arrays.modulusCanonical
      (canonicalPair_canonical p operand).1
      (canonicalPair_canonical p operand).2
      (reducedPair_array_bound p curve component arrays valid.monic operand reduced).1
      (reducedPair_array_bound p curve component arrays valid.monic operand reduced).2
      projected cache twoNonzero inverseF quotientF cubicCertificate = .ok bit) :
    ValueDecision component.modulus curve operand bit := by
  have decision := sourceZeroCall_ok p hom original arrays.initial
    (canonicalPair p operand).constant
    (canonicalPair p operand).timesY arrays.curveArray model
    component.yRoot (sourceParentValid p original curve component valid arrays)
    originalSquarefree arrays.modulusCanonical
    (canonicalPair_canonical p operand).1
    (canonicalPair_canonical p operand).2
    (reducedPair_array_bound p curve component arrays valid.monic operand reduced).1
    (reducedPair_array_bound p curve component arrays valid.monic operand reduced).2
    projected cache twoNonzero inverseF quotientF cubicCertificate bit returned
  simpa only [arrays.modulusCorrect, arrays.curveCorrect,
    canonicalPair_correct] using decision

theorem reifiedZeroCall_error (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (operand : Pair (Polynomial (ZMod p)))
    (reduced : ReducedPair component.modulus operand)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (projected : ∀ root, component.yRoot = some root →
      (canonicalPair p operand).timesY = [])
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (children : RuntimeSplit (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩)
    (returned : sourceZeroCall p hom original arrays.initial
      (canonicalPair p operand).constant
      (canonicalPair p operand).timesY arrays.curveArray model
      component.yRoot (sourceParentValid p original curve component valid arrays)
      originalSquarefree arrays.modulusCanonical
      (canonicalPair_canonical p operand).1
      (canonicalPair_canonical p operand).2
      (reducedPair_array_bound p curve component arrays valid.monic operand reduced).1
      (reducedPair_array_bound p curve component arrays valid.monic operand reduced).2
      projected cache twoNonzero inverseF quotientF cubicCertificate =
        .error children) :
    SchoofIntegerSplitInvariant.Preserved original
      (poly p arrays.curveArray)
      (normalizeSplit children) ∧
    RootNormalized (normalizeSplit children).left ∧
      RootNormalized (normalizeSplit children).right := by
  obtain ⟨_, _, preserved⟩ := sourceZeroCall_error p hom original
    arrays.initial (canonicalPair p operand).constant
    (canonicalPair p operand).timesY arrays.curveArray model
    component.yRoot (sourceParentValid p original curve component valid arrays)
    originalSquarefree arrays.modulusCanonical
    (canonicalPair_canonical p operand).1
    (canonicalPair_canonical p operand).2
    (reducedPair_array_bound p curve component arrays valid.monic operand reduced).1
    (reducedPair_array_bound p curve component arrays valid.monic operand reduced).2
    projected cache twoNonzero inverseF quotientF cubicCertificate children returned
  have normalized := preserved_normalizeSplit original
    (poly p arrays.curveArray) children preserved
  have roots := normalizedSplit_children_roots children
    preserved.1.monic preserved.2.1.monic
  exact ⟨normalized, roots⟩

end Cryptopals.SEAElkiesReifiedZeroCall
