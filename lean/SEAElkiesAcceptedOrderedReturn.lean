import SEAElkiesAcceptedSourceReturn
import SEAElkiesSourceReturnBridge
import SEAElkiesSourceComparisonBridge

set_option autoImplicit false

/-! The accepted SEA trace theorem specialized to the ordered Python/C#
leaf control flow. The source count receipt is now a theorem, not a premise.
Arithmetic callback and geometric leaf certificates remain explicit. -/
namespace Cryptopals.SEAElkiesAcceptedOrderedReturn

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan SchoofIntBridge SchoofDivisionSource
open SchoofTorsionRing (fromCoefficients Pair)
open SEAElkiesSourceReturnReceipt

private noncomputable abbrev curvePoly (p : Nat) (a b : Int) : Polynomial (ZMod p) :=
  SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)

set_option linter.style.haveILetI false in
theorem accepted_ordered_source_returns_trace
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
    (compare : ∀ component : RuntimeComponent (ZMod p),
      Fin initial.length × Bool →
        Except (RuntimeSplit (curvePoly p a b) component) Bool)
    (advance : ∀ component : RuntimeComponent (ZMod p),
      Fin initial.length → Except (RuntimeSplit (curvePoly p a b) component) Unit)
    (leafTranscript : ∀ component residue,
      SEAElkiesSourceControlFlow.attempt (curvePoly p a b) initial.length
        order prepare kernel compare advance component =
          RuntimeAttempt.result residue →
        SEAElkiesSourceBranchTrace.SourceLeafTranscript
          (a : ZMod p) (b : ZMod p) component initial.length
          (castCoefficients p initial).reverse)
    (residue : Nat)
    (accepted : SEAElkiesHostRetryReturn.sourceRetryTrace
      (curvePoly p a b)
      (SEAElkiesSourceControlFlow.attempt (curvePoly p a b) initial.length
        order prepare kernel compare advance)
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
        some residue)
    (odd : p % 2 = 1)
    (distinct : (p : ZMod (2 * initial.length + 1)) ≠ 0)
    (python : Bool)
    (zero : ∀ _component : RuntimeComponent (ZMod p),
      Pair ((ZMod p)[X]) → Option Bool)
    (certified : ∀ component,
      SEAElkiesSourceControlFlow.attempt (curvePoly p a b) initial.length
        order prepare kernel compare advance component =
          RuntimeAttempt.result residue →
      ∀ value bit, zero component value = some bit →
        SEAElkiesSourceBranchTrace.ValueDecision component.modulus
          (curvePoly p a b) value bit)
    (comparisonRefines : ∀ component candidate bit,
      compare component candidate = .ok bit →
      SEAElkiesSamePointHost.sourceSameReturn component.modulus
        (curvePoly p a b) (zero component)
        (hostFrobenius python component.modulus
          (curvePoly p a b) p (componentBase component))
        (signedRaw component.modulus (curvePoly p a b)
          (a : ZMod p) (componentBase component) candidate) =
          some bit) :
    (SchoofGeneralFrobenius.actualTrace p a b :
      ZMod (2 * initial.length + 1)) =
      (residue : ZMod (2 * initial.length + 1)) +
        (p : ZMod (2 * initial.length + 1)) /
          (residue : ZMod (2 * initial.length + 1)) := by
  apply SEAElkiesAcceptedSourceReturn.accepted_source_kernel_array_returns_trace_of_host_comparison
    p a b largeField twoNonzero initial positive coefficients
    divisionReturned remainderZero
    (SEAElkiesSourceControlFlow.attempt (curvePoly p a b) initial.length
      order prepare kernel compare advance)
    leafTranscript residue accepted odd distinct python
    (fun component pair => observedBool (compare component pair))
    zero certified ?_ ?_
  · intro component returned candidate
    exact SEAElkiesSourceComparisonVisits.attempt_comparison_return
      (curvePoly p a b) initial.length
      order prepare kernel compare advance
      (fun component candidate =>
        SEAElkiesSamePointHost.sourceSameReturn component.modulus
          (curvePoly p a b) (zero component)
          (hostFrobenius python component.modulus
            (curvePoly p a b) p (componentBase component))
          (signedRaw component.modulus (curvePoly p a b)
            (a : ZMod p) (componentBase component) candidate))
      comparisonRefines component residue returned candidate
  · intro component returned
    exact attempt_return_receipt (curvePoly p a b) initial.length
      order prepare kernel compare advance component residue returned

end Cryptopals.SEAElkiesAcceptedOrderedReturn
