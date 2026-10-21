import SEAElkiesAcceptedOrderedReturn
import SEAElkiesSourceSamePointCall

set_option autoImplicit false

/-! The accepted SEA trace endpoint with the source's actual ordered
same-point control flow. The remaining low-level callback is the checked
zero/unit/split decision in the quotient ring. -/
namespace Cryptopals.SEAElkiesAcceptedZeroCallReturn

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan SchoofIntBridge SchoofDivisionSource
open SchoofTorsionRing (fromCoefficients Pair)
open SEAElkiesSourceSamePointCall

private noncomputable abbrev curvePoly (p : Nat) (a b : Int) : Polynomial (ZMod p) :=
  SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)

private noncomputable def signedCompareCall
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (d : Nat) (python : Bool)
    (zeroCall : ∀ component : RuntimeComponent (ZMod p),
      Pair ((ZMod p)[X]) →
        Except (RuntimeSplit (curvePoly p a b) component) Bool)
    (component : RuntimeComponent (ZMod p))
    (candidate : Fin d × Bool) :
    Except (RuntimeSplit (curvePoly p a b) component) Bool :=
  sourceSameCall component.modulus (curvePoly p a b)
    (zeroCall component)
    (hostFrobenius python component.modulus
      (curvePoly p a b) p (componentBase component))
    (signedRaw component.modulus (curvePoly p a b)
      (a : ZMod p) (componentBase component) candidate)

set_option linter.style.haveILetI false in
theorem accepted_zero_call_returns_trace
    (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (largeField : 3 < p)
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (initial : List Int) (positive : 0 < initial.length)
    [Fact (Nat.Prime (2 * initial.length + 1))]
    (coefficients : List Int)
    (divisionReturned : SchoofDivisionSource.divisionPolynomial p a b
      (2 * initial.length + 1) = some coefficients)
    (remainderZero :
      (SchoofIntBridge.sourceDivisionResult p initial
        coefficients 1 1 (by simp)).2 = [])
    (order : ∀ component : RuntimeComponent (ZMod p),
      Except (RuntimeSplit (curvePoly p a b) component) Bool)
    (prepare : ∀ component : RuntimeComponent (ZMod p),
      Except (RuntimeSplit (curvePoly p a b) component) Unit)
    (kernel : ∀ component : RuntimeComponent (ZMod p),
      Fin initial.length → Except (RuntimeSplit (curvePoly p a b) component) Bool)
    (zeroCall : ∀ component : RuntimeComponent (ZMod p),
      Pair ((ZMod p)[X]) →
        Except (RuntimeSplit (curvePoly p a b) component) Bool)
    (advance : ∀ component : RuntimeComponent (ZMod p),
      Fin initial.length → Except (RuntimeSplit (curvePoly p a b) component) Unit)
    (python : Bool)
    (leafTranscript : ∀ component residue,
      SEAElkiesSourceControlFlow.attempt (curvePoly p a b) initial.length
        order prepare kernel
        (signedCompareCall p a b initial.length python zeroCall)
        advance component = RuntimeAttempt.result residue →
        SEAElkiesSourceBranchTrace.SourceLeafTranscript
          (a : ZMod p) (b : ZMod p) component initial.length
          (castCoefficients p initial).reverse)
    (residue : Nat)
    (accepted : SEAElkiesHostRetryReturn.sourceRetryTrace
      (curvePoly p a b)
      (SEAElkiesSourceControlFlow.attempt (curvePoly p a b) initial.length
        order prepare kernel
        (signedCompareCall p a b initial.length python zeroCall)
        advance)
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
        some residue)
    (odd : p % 2 = 1)
    (distinct : (p : ZMod (2 * initial.length + 1)) ≠ 0)
    (certified : ∀ component value bit,
      zeroCall component value = .ok bit →
        SEAElkiesSourceBranchTrace.ValueDecision component.modulus
          (curvePoly p a b) value bit) :
    (SchoofGeneralFrobenius.actualTrace p a b :
      ZMod (2 * initial.length + 1)) =
      (residue : ZMod (2 * initial.length + 1)) +
        (p : ZMod (2 * initial.length + 1)) /
          (residue : ZMod (2 * initial.length + 1)) := by
  apply SEAElkiesAcceptedOrderedReturn.accepted_ordered_source_returns_trace
    p a b largeField twoNonzero initial positive coefficients
    divisionReturned remainderZero order prepare kernel
    (signedCompareCall p a b initial.length python zeroCall)
    advance leafTranscript residue accepted odd distinct python
    (fun component value => zeroOption (zeroCall component) value)
  · intro component returned value bit zeroReturned
    cases call : zeroCall component value with
    | error split =>
        simp [zeroOption, optionOfCall, call] at zeroReturned
    | ok observed =>
        have equal : observed = bit := by
          simpa [zeroOption, optionOfCall, call] using zeroReturned
        subst observed
        exact certified component value bit call
  · intro component candidate bit returned
    exact source_same_call_refines component.modulus
      (curvePoly p a b) (zeroCall component)
      (hostFrobenius python component.modulus
        (curvePoly p a b) p (componentBase component))
      (signedRaw component.modulus (curvePoly p a b)
        (a : ZMod p) (componentBase component) candidate)
      bit returned

end Cryptopals.SEAElkiesAcceptedZeroCallReturn
