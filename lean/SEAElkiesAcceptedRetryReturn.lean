import SEAElkiesAcceptedArrayReturn
import SEAElkiesRetryAncestry

set_option autoImplicit false

/-! An accepted source factor and a compatible point select a successful
retry leaf. Its checked ancestry and finite scan receipts give the trace
formula without separately supplying a selected leaf or kernel root. -/
namespace Cryptopals.SEAElkiesAcceptedRetryReturn

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan SchoofIntBridge SchoofDivisionSource
open SchoofTorsionRing (fromCoefficients)

theorem accepted_source_kernel_array_retry_returns_trace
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
    (attempt : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        component)
    (leafTranscript : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        SEAElkiesSourceBranchTrace.SourceLeafTranscript
          (a : ZMod p) (b : ZMod p) component initial.length
          (castCoefficients p initial).reverse)
    (residue : Nat)
    (accepted : retryTrace
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) attempt
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
          some residue)
    (x y : K)
    (startCompatible :
      (⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ :
        RuntimeComponent (ZMod p)).compatibleOver
          (algebraMap (ZMod p) K)
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) x y)
    (onCurve : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y)
    (odd : p % 2 = 1)
    (distinct : (p : ZMod (2 * initial.length + 1)) ≠ 0)
    (python : Bool)
    (compare : ∀ _component : RuntimeComponent (ZMod p),
      Fin initial.length × Bool → Bool)
    (transcript : ∀ component,
      attempt component = RuntimeAttempt.result residue →
      ∀ candidate,
        SEAElkiesSourceSamePointTrace.SameTrace component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
          (hostFrobenius python component.modulus
            (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) p
            (componentBase component))
          (signedRaw component.modulus
            (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
            (a : ZMod p) (componentBase component) candidate)
          (compare component candidate)) :
    ∃ component : RuntimeComponent (ZMod p), ∃ scalar : Nat,
      attempt component = RuntimeAttempt.result residue ∧
      SEAElkiesSignedScanLoop.sourceResult initial.length
        (compare component) = some scalar ∧
      (SchoofGeneralFrobenius.actualTrace p a b :
        ZMod (2 * initial.length + 1)) =
        (scalar : ZMod (2 * initial.length + 1)) +
          (p : ZMod (2 * initial.length + 1)) /
            (scalar : ZMod (2 * initial.length + 1)) := by
  obtain ⟨component, leafResult, ancestor, compatible⟩ :=
    SEAElkiesRetryAncestry.successful_leaf_for_point
      (algebraMap (ZMod p) K)
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
      attempt
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩
      residue x y accepted startCompatible
  let point := SchoofProjectiveScale.decoded
    (SchoofProjectiveScale.affineCertified (a : K) (b : K) x y onCurve)
  have nonzero : point ≠ 0 := by
    simp [point, SchoofProjectiveScale.decoded_affineCertified]
  obtain ⟨scalar, returned, trace⟩ :=
    SEAElkiesAcceptedArrayReturn.accepted_source_kernel_array_leaf_scan_returns_trace
      p a b largeField twoNonzero initial positive coefficients
      divisionReturned remainderZero attempt leafTranscript residue accepted
      component x y compatible onCurve odd point rfl nonzero distinct
      ancestor (leafTranscript component residue leafResult) python
      (compare component) (transcript component leafResult)
  exact ⟨component, scalar, leafResult, returned, trace⟩

end Cryptopals.SEAElkiesAcceptedRetryReturn
