import SEAElkiesSignedSameOperand
import SEAElkiesReifiedZeroCall
import SEAElkiesSourceZeroStepBridge

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! A source zero call for each literal signed same-point operand. The
reduction, canonical-array bound, and linear projection preconditions
are derived from the actual Frobenius and signed-candidate expressions. -/
namespace Cryptopals.SEAElkiesSignedSameZeroCall

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SchoofIntegerZeroCacheRun SchoofIntegerZeroTest
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedZeroOperands SEAElkiesReachedArrayBounds
open SEAElkiesReifiedZeroCall SEAElkiesSourceZeroCall
open SEAElkiesSignedSameOperand
open SEAElkiesSourceZeroStepBridge
open SEAElkiesReachedTrajectory SEAElkiesReachedRootNormalization
open SEAElkiesSourceBranchTrace

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

noncomputable def signedSameZeroCall
    (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) (kind : Kind) :
    Except (RuntimeSplit (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩) Bool :=
  let value := signedValue p component curve a python candidate kind
  let reduced := signed_value_reduced p original curve component valid
    a python candidate kind
  let projected := signed_value_projected p component curve a
    python candidate kind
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

theorem signedSameZeroCall_ok
    (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) (kind : Kind) (bit : Bool)
    (returned : signedSameZeroCall p hom original curve component valid
      arrays model originalSquarefree cache twoNonzero inverseF quotientF
      cubicCertificate a python candidate kind = .ok bit) :
    ValueDecision component.modulus curve
      (signedValue p component curve a python candidate kind) bit := by
  exact reifiedZeroCall_ok p hom original curve component valid arrays
    (signedValue p component curve a python candidate kind)
    (signed_value_reduced p original curve component valid
      a python candidate kind) model originalSquarefree
    (signed_value_projected p component curve a python candidate kind)
    cache twoNonzero inverseF quotientF cubicCertificate bit
    (by simpa only [signedSameZeroCall] using returned)

/-- A successful stateless comparison step carries the same checked
source-array decision as a successful component-local cached call. This
closes the normal-result direction for each of the four signed operands;
the cache snapshot affects only which inverse check supplies the result. -/
theorem stateless_signed_zero_ok
    (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) (kind : Kind) (bit : Bool)
    (returned : statelessStep p arrays.initial
      (fun value => model.norm value.constant value.timesY)
      (canonicalPair p
        (signedValue p component curve a python candidate kind)) =
        .ok bit) :
    ValueDecision component.modulus curve
      (signedValue p component curve a python candidate kind) bit := by
  let value := canonicalPair p
    (signedValue p component curve a python candidate kind)
  have zero : zeroTestWith p arrays.initial
      (fun entry => model.norm entry.constant entry.timesY) value =
        some bit := by
    cases h : zeroTestWith p arrays.initial
        (fun entry => model.norm entry.constant entry.timesY) value with
    | none => simp [statelessStep, value, h] at returned
    | some observed =>
        have equal : observed = bit := by
          simpa [statelessStep, value, h] using returned
        subst observed
        rfl
  have cachedZero : cachedZeroTest p arrays.initial
      (fun entry => model.norm entry.constant entry.timesY) cache value =
        some bit := by
    rw [cachedZeroTest_eq_uncached]
    exact zero
  have call : signedSameZeroCall p hom original curve component valid
      arrays model originalSquarefree cache twoNonzero inverseF quotientF
      cubicCertificate a python candidate kind = .ok bit := by
    simp [signedSameZeroCall, sourceZeroCall, value, cachedZero]
  exact signedSameZeroCall_ok p hom original curve component valid arrays
    model originalSquarefree cache twoNonzero inverseF quotientF
    cubicCertificate a python candidate kind bit call

theorem failed_step_checked_children
    (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) (kind : Kind)
    (failed : step p arrays.initial
      (fun value => model.norm value.constant value.timesY) cache
      (canonicalPair p
        (signedValue p component curve a python candidate kind)) =
        .error (canonicalPair p
          (signedValue p component curve a python candidate kind))) :
    ∃ children : RuntimeSplit (poly p arrays.curveArray)
        ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩,
      signedSameZeroCall p hom original curve component valid arrays
        model originalSquarefree cache twoNonzero inverseF quotientF
        cubicCertificate a python candidate kind = .error children ∧
      SchoofIntegerSplitInvariant.Preserved original
        (poly p arrays.curveArray) (normalizeSplit children) ∧
      RootNormalized (normalizeSplit children).left ∧
        RootNormalized (normalizeSplit children).right := by
  let value := signedValue p component curve a python candidate kind
  let reduced := signed_value_reduced p original curve component valid
    a python candidate kind
  let projected := signed_value_projected p component curve a
    python candidate kind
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
  have reached : signedSameZeroCall p hom original curve component
      valid arrays model originalSquarefree cache twoNonzero
      inverseF quotientF cubicCertificate a python candidate kind =
        .error children := by
    simpa only [signedSameZeroCall] using call
  obtain ⟨preserved, left, right⟩ := reifiedZeroCall_error
    p hom original curve component valid arrays value reduced model
    originalSquarefree projected cache twoNonzero inverseF quotientF
    cubicCertificate children call
  exact ⟨children, reached, preserved, left, right⟩

end Cryptopals.SEAElkiesSignedSameZeroCall
