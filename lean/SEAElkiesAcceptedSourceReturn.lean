import SEAElkiesAcceptedStartPoint
import SEAElkiesHostMatchLoop
import SEAElkiesSamePointHost
import SEAElkiesHostRetryReturn

set_option autoImplicit false

/-! The checked source factor, accepted retry, and finite leaf/scan
receipts produce an actual trace residue. The compatible initial point
is constructed from the accepted cyclic-kernel generator. -/
namespace Cryptopals.SEAElkiesAcceptedSourceReturn

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesLeafTranscript SEAElkiesFrobeniusOperand
open SEAElkiesIncrementalBaseChange SEAElkiesCandidateOperand
open SEAElkiesSignedScan SchoofIntBridge SchoofDivisionSource
open SchoofTorsionRing (fromCoefficients Pair)

set_option linter.style.haveILetI false in
theorem accepted_source_kernel_array_returns_trace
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
  haveI : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic := by
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  haveI : (QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic := by
    have same : QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod p) K) (a : ZMod p))
        ((algebraMap (ZMod p) K) (b : ZMod p)) =
          QuadraticTwistCount.shortCurve (a : K) (b : K) := by simp
    rw [same]
    infer_instance
  let kernel := fromCoefficients (castCoefficients p (initial ++ [1]))
  have sourceGenerator :=
    SEAElkiesSourceFactorAcceptance.accepted_source_kernel_array_identifies_cyclic_kernel
      p a b largeField (algebraMap (ZMod p) K) twoNonzero
      initial positive (Fact.out : Nat.Prime (2 * initial.length + 1))
      coefficients divisionReturned remainderZero attempt leafTranscript
      residue accepted
  have generator := SEAElkiesAcceptedGeneratorCast.accepted_generator_cast
    p initial.length a b kernel sourceGenerator
  obtain ⟨x, y, onCurve, startCompatible⟩ :=
    SEAElkiesAcceptedStartPoint.accepted_generator_supplies_start_point
      p initial.length a b positive kernel generator
  exact SEAElkiesAcceptedRetryReturn.accepted_source_kernel_array_retry_returns_trace
    p a b largeField twoNonzero initial positive coefficients
    divisionReturned remainderZero attempt leafTranscript residue accepted
    x y startCompatible onCurve odd distinct python compare transcript

/-- The remaining host return receipt equates the modeled retry result to
the source scan's sole entry. Once supplied, the retry residue itself is
the mathematical trace residue. -/
theorem returned_residue_of_scan_receipt
    (p d : Nat) [Fact (Nat.Prime p)]
    [Fact (Nat.Prime (2 * d + 1))]
    (a b : Int)
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (attempt : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        component)
    (compare : ∀ _component : RuntimeComponent (ZMod p),
      Fin d × Bool → Bool)
    (residue : Nat)
    (certified :
      ∃ component : RuntimeComponent (ZMod p), ∃ scalar : Nat,
        attempt component = RuntimeAttempt.result residue ∧
        SEAElkiesSignedScanLoop.sourceResult d
          (compare component) = some scalar ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
          (scalar : ZMod (2 * d + 1)) +
            (p : ZMod (2 * d + 1)) / (scalar : ZMod (2 * d + 1)))
    (returnReceipt : ∀ component,
      attempt component = RuntimeAttempt.result residue →
      SEAElkiesSignedScanLoop.sourceResult d (compare component) =
        some residue) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
      (residue : ZMod (2 * d + 1)) +
        (p : ZMod (2 * d + 1)) / (residue : ZMod (2 * d + 1)) := by
  obtain ⟨component, scalar, leafResult, scanned, trace⟩ := certified
  have equal : scalar = residue := Option.some.inj
    (scanned.symm.trans (returnReceipt component leafResult))
  simpa only [equal] using trace

/-- The host-shaped `Count == 1` / `len == 1` return receipt suffices for
the same trace equation, via the proved accumulator-loop refinement. -/
theorem returned_residue_of_count_receipt
    (p d : Nat) [Fact (Nat.Prime p)]
    [Fact (Nat.Prime (2 * d + 1))]
    (a b : Int)
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (attempt : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        component)
    (compare : ∀ _component : RuntimeComponent (ZMod p),
      Fin d × Bool → Bool)
    (residue : Nat)
    (certified :
      ∃ component : RuntimeComponent (ZMod p), ∃ scalar : Nat,
        attempt component = RuntimeAttempt.result residue ∧
        SEAElkiesSignedScanLoop.sourceResult d
          (compare component) = some scalar ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
          (scalar : ZMod (2 * d + 1)) +
            (p : ZMod (2 * d + 1)) / (scalar : ZMod (2 * d + 1)))
    (returnReceipt : ∀ component,
      attempt component = RuntimeAttempt.result residue →
      SEAElkiesHostMatchLoop.sourceCountResult d (compare component) =
        some residue) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
      (residue : ZMod (2 * d + 1)) +
        (p : ZMod (2 * d + 1)) / (residue : ZMod (2 * d + 1)) := by
  apply returned_residue_of_scan_receipt p d a b attempt compare residue
    certified
  intro component leafResult
  rw [← SEAElkiesHostMatchLoop.source_count_result_eq]
  exact returnReceipt component leafResult

set_option linter.style.haveILetI false in
/-- The accepted-factor trace theorem takes successful source-shaped
comparison returns and their zero/inverse certificates directly. The
`SameTrace` premise is constructed from the host's short-circuit order. -/
theorem accepted_source_kernel_array_returns_trace_of_host_comparison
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
    (accepted : SEAElkiesHostRetryReturn.sourceRetryTrace
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) attempt
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
          some residue)
    (odd : p % 2 = 1)
    (distinct : (p : ZMod (2 * initial.length + 1)) ≠ 0)
    (python : Bool)
    (compare : ∀ _component : RuntimeComponent (ZMod p),
      Fin initial.length × Bool → Bool)
    (zero : ∀ _component : RuntimeComponent (ZMod p),
      Pair ((ZMod p)[X]) → Option Bool)
    (certified : ∀ component,
      attempt component = RuntimeAttempt.result residue →
      ∀ value bit, zero component value = some bit →
        SEAElkiesSourceBranchTrace.ValueDecision component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) value bit)
    (comparisonReturned : ∀ component,
      attempt component = RuntimeAttempt.result residue →
      ∀ candidate,
      SEAElkiesSamePointHost.sourceSameReturn component.modulus
        (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        (zero component)
        (hostFrobenius python component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) p
          (componentBase component))
        (signedRaw component.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
          (a : ZMod p) (componentBase component) candidate) =
          some (compare component candidate))
    (returnReceipt : ∀ component,
      attempt component = RuntimeAttempt.result residue →
      SEAElkiesHostMatchLoop.sourceCountResult initial.length
        (compare component) = some residue) :
    (SchoofGeneralFrobenius.actualTrace p a b :
      ZMod (2 * initial.length + 1)) =
      (residue : ZMod (2 * initial.length + 1)) +
        (p : ZMod (2 * initial.length + 1)) /
          (residue : ZMod (2 * initial.length + 1)) := by
  have acceptedModel : retryTrace
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) attempt
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
          some residue := by
    rw [← SEAElkiesHostRetryReturn.source_retry_trace_eq]
    exact accepted
  apply returned_residue_of_count_receipt p initial.length a b
    attempt compare residue ?_ returnReceipt
  apply accepted_source_kernel_array_returns_trace p a b largeField
    twoNonzero initial positive coefficients divisionReturned remainderZero
    attempt leafTranscript residue acceptedModel odd distinct python compare
  intro component leafResult candidate
  exact SEAElkiesSamePointHost.same_trace_of_return
    component.modulus
    (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
    (zero component) (certified component leafResult)
    (hostFrobenius python component.modulus
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) p
      (componentBase component))
    (signedRaw component.modulus
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
      (a : ZMod p) (componentBase component) candidate)
    (compare component candidate)
    (comparisonReturned component leafResult candidate)

end Cryptopals.SEAElkiesAcceptedSourceReturn
