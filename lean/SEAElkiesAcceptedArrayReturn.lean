import SEAElkiesAcceptedGeneratorReturn
import SEAElkiesSourceFactorAcceptance

set_option autoImplicit false

/-! A checked source kernel array and an accepted retry receipt feed the
signed scan at a nonzero root of that very kernel. -/
namespace Cryptopals.SEAElkiesAcceptedArrayReturn

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan SchoofIntBridge SchoofDivisionSource
open SchoofTorsionRing (fromCoefficients)

set_option linter.style.haveILetI false in
theorem accepted_source_kernel_array_leaf_scan_returns_trace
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
    (component : RuntimeComponent (ZMod p))
    (x y : K)
    (compatible : component.compatibleOver
      (algebraMap (ZMod p) K)
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) x y)
    (onCurve : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y)
    (odd : p % 2 = 1)
    (point : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (point_eq : point = SchoofProjectiveScale.decoded
      (SchoofProjectiveScale.affineCertified
        (a : K) (b : K) x y onCurve))
    (nonzero : point ≠ 0)
    (distinct : (p : ZMod (2 * initial.length + 1)) ≠ 0)
    (ancestor : component.modulus ∣
      fromCoefficients (castCoefficients p (initial ++ [1])))
    (leaf : SEAElkiesSourceBranchTrace.SourceLeafTranscript
      (a : ZMod p) (b : ZMod p) component initial.length
      (castCoefficients p initial).reverse)
    (python : Bool)
    (compare : Fin initial.length × Bool → Bool)
    (transcript : ∀ candidate,
      SEAElkiesSourceSamePointTrace.SameTrace component.modulus
        (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        (hostFrobenius python component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) p
          (componentBase component))
        (signedRaw component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
          (a : ZMod p) (componentBase component) candidate)
        (compare candidate)) :
    ∃ scalar : Nat,
      SEAElkiesSignedScanLoop.sourceResult initial.length compare =
        some scalar ∧
      (SchoofGeneralFrobenius.actualTrace p a b :
        ZMod (2 * initial.length + 1)) =
        (scalar : ZMod (2 * initial.length + 1)) +
          (p : ZMod (2 * initial.length + 1)) /
            (scalar : ZMod (2 * initial.length + 1)) := by
  haveI : (QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic := by
    have same : QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod p) K) (a : ZMod p))
        ((algebraMap (ZMod p) K) (b : ZMod p)) =
          QuadraticTwistCount.shortCurve (a : K) (b : K) := by simp
    rw [same, ← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  have full :=
    SEAElkiesSourceFactorAcceptance.accepted_source_kernel_array_identifies_cyclic_kernel
      p a b largeField (algebraMap (ZMod p) K) twoNonzero
      initial positive (Fact.out : Nat.Prime (2 * initial.length + 1))
      coefficients divisionReturned remainderZero attempt leafTranscript
      residue accepted
  have xcoord : WeierstrassCurve.Affine.Point.xCoord point = x := by
    rw [point_eq, SchoofProjectiveScale.decoded_affineCertified]
    rfl
  obtain ⟨quotient, factor⟩ := ancestor
  have root : (fromCoefficients
      (castCoefficients p (initial ++ [1]))).eval₂
        (algebraMap (ZMod p) K)
        (WeierstrassCurve.Affine.Point.xCoord point) = 0 := by
    rw [xcoord, factor, Polynomial.eval₂_mul, compatible.1, zero_mul]
  exact SEAElkiesAcceptedGeneratorReturn.accepted_generator_leaf_scan_returns_trace
    p initial.length a b component x y compatible onCurve odd point point_eq
    positive nonzero distinct
    (fromCoefficients (castCoefficients p (initial ++ [1]))) root full
    (castCoefficients p initial).reverse leaf python compare transcript

end Cryptopals.SEAElkiesAcceptedArrayReturn
