import SEAElkiesCheckedCyclicKernel
import SEAElkiesAcceptedCheckedComparison
import SEAElkiesSelectedRootReturn
import SEAElkiesAcceptedStartPoint
import SEAElkiesAcceptedGeneratorCast
import SEAElkiesSourceFactorAcceptance

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Connect a successful checked retry to the actual Frobenius trace.
The retry follows a chosen point through both split branches, preserving
validity and normalized roots. Its reached leaf supplies the finite
addition/kernel transcript, all signed comparison traces, and the sole
returned scalar. -/
namespace Cryptopals.SEAElkiesCheckedAcceptedTrace

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesSourceControlFlow SEAElkiesHostRetryReturn
open SEAElkiesTotalCallbacks SEAElkiesInstantiatedCallbacks
open SEAElkiesReachedTrajectory SEAElkiesPureGuards
open SEAElkiesAcceptedCheckedLeafTranscript
open SEAElkiesAcceptedCheckedComparison
open SEAElkiesRetryInvariantCoverage
open SEAElkiesSourceReturnReceipt
open SEAElkiesLeafTranscript SEAElkiesSignedScan

set_option linter.style.haveILetI false in
theorem accepted_trace_of_full_kernel
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (ctx : Context p K)
    (homEq : ctx.hom = algebraMap (ZMod p) K)
    (aEq : ctx.a = (a : ZMod p))
    (curveEq : ctx.curve = SchoofTorsionRing.cubic
      (a : ZMod p) (b : ZMod p))
    (d : Nat) (positive : 0 < d)
    [Fact (Nat.Prime (2 * d + 1))]
    (kernel : Polynomial (ZMod p))
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (leadingOne : kernelLow.getLast nonempty = 1)
    (full : ∃ generator : (QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point,
      addOrderOf generator = 2 * d + 1 ∧
        kernel.map (algebraMap (ZMod p) K) =
          SEAElkiesCyclicKernel.cyclicKernel
            WeierstrassCurve.Affine.Point.xCoord generator d)
    (valid : Valid ctx.original ctx.curve
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)))
    (normalized : RootNormalized
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)))
    (residue : Nat)
    (accepted : sourceRetryTrace ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      ⟨kernel, none⟩ = some residue)
    (odd : p % 2 = 1)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
      (residue : ZMod (2 * d + 1)) +
        (p : ZMod (2 * d + 1)) /
          (residue : ZMod (2 * d + 1)) := by
  haveI : (QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic := by
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  obtain ⟨x, y, onCurve, startCompatible⟩ :=
    SEAElkiesAcceptedStartPoint.accepted_generator_supplies_start_point
      p d a b positive kernel full
  have startCompatibleCtx :
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)).compatibleOver
        ctx.hom ctx.curve x y := by
    simpa only [homEq, curveEq] using startCompatible
  have checkedCurve : ctx.curve =
      SchoofTorsionRing.cubic ctx.a (b : ZMod p) := by
    simpa only [aEq] using curveEq
  obtain ⟨leaf, leafResult, _, leafValid, leafNormalized,
      leafCompatibleCtx⟩ :=
    successful_leaf_for_point_valid_normalized ctx.hom ctx.original
      ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      (fun child children childValid childNormalized returned =>
        SEAElkiesCheckedAttemptSplit.attempt_split_preserved p ctx d
          kernelLow nonempty child childValid childNormalized
          children returned)
      ⟨kernel, none⟩ valid normalized residue accepted x y
      startCompatibleCtx
  have leafCompatible : leaf.compatibleOver
      (algebraMap (ZMod p) K)
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) x y := by
    simpa only [homEq, curveEq] using leafCompatibleCtx
  have leafTranscript := result_leaf_transcript p ctx
    (b : ZMod p) checkedCurve d kernelLow nonempty leadingOne
    leaf leafValid leafNormalized residue leafResult
  have leafTranscriptSource :
      SEAElkiesSourceBranchTrace.SourceLeafTranscript
        (a : ZMod p) (b : ZMod p) leaf d
        kernelLow.dropLast.reverse := by
    simpa only [aEq] using leafTranscript
  let sourceCompare : Fin d × Bool → Bool :=
    fun candidate => observedBool (compare p ctx leaf candidate)
  have comparisonTrace : ∀ candidate,
      SEAElkiesSourceSamePointTrace.SameTrace leaf.modulus
        (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        (SEAElkiesFrobeniusOperand.hostFrobenius ctx.python
          leaf.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) p
          (componentBase leaf))
        (SEAElkiesCandidateOperand.signedRaw leaf.modulus
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
          (a : ZMod p) (componentBase leaf) candidate)
        (sourceCompare candidate) := by
    intro candidate
    simpa only [aEq, curveEq, sourceCompare] using
      result_comparison_trace p ctx d kernelLow nonempty leaf
        leafValid leafNormalized residue leafResult candidate
  let point := SchoofProjectiveScale.decoded
    (SchoofProjectiveScale.affineCertified (a : K) (b : K)
      x y onCurve)
  have nonzero : point ≠ 0 := by
    simp [point, SchoofProjectiveScale.decoded_affineCertified]
  have root : kernel.eval₂ (algebraMap (ZMod p) K)
      (WeierstrassCurve.Affine.Point.xCoord point) = 0 := by
    simpa [point, SchoofProjectiveScale.decoded_affineCertified] using
      startCompatible.1
  obtain ⟨generator, generatorOrder, kernelFull⟩ := full
  obtain ⟨scalar, scanned, trace⟩ :=
    SEAElkiesSelectedRootReturn.selected_root_leaf_scan_returns_trace
      p d a b leaf x y leafCompatible onCurve odd point rfl
      positive generator generatorOrder nonzero distinct kernel root
      kernelFull kernelLow.dropLast.reverse leafTranscriptSource
      ctx.python sourceCompare comparisonTrace
  have countReceipt : SEAElkiesHostMatchLoop.sourceCountResult d
      sourceCompare = some residue := by
    exact attempt_return_receipt ctx.curve d
      (orderCall ctx.curve) (prepare ctx.curve)
      (fun child index => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty index.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child index => advance p ctx child index.val)
      leaf residue leafResult
  have sourceReceipt : SEAElkiesSignedScanLoop.sourceResult d
      sourceCompare = some residue := by
    rw [← SEAElkiesHostMatchLoop.source_count_result_eq]
    exact countReceipt
  have scalarEq : scalar = residue :=
    Option.some.inj (scanned.symm.trans sourceReceipt)
  simpa only [scalarEq] using trace

set_option linter.style.haveILetI false in
/-- The final accepted trace formula for the fully checked mathematical
retry machine. The odd division-factor and source-array premises are
explicit certificates; no unchecked leaf transcript or comparison
refinement premise remains. -/
theorem accepted_checked_retry_returns_trace
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (ctx : Context p K)
    (homEq : ctx.hom = algebraMap (ZMod p) K)
    (aEq : ctx.a = (a : ZMod p))
    (curveEq : ctx.curve = SchoofTorsionRing.cubic
      (a : ZMod p) (b : ZMod p))
    (d : Nat) (positive : 0 < d)
    [Fact (Nat.Prime (2 * d + 1))]
    (kernel : Polynomial (ZMod p))
    (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (leadingOne : kernelLow.getLast nonempty = 1)
    (encoding : SchoofTorsionRing.fromCoefficients
      (kernelLow.dropLast.reverse.reverse ++ [1]) = kernel)
    (divides : kernel ∣
      (SchoofTorsionRing.shortCurve
        (a : ZMod p) (b : ZMod p)).preΨ
          ((2 * d + 1 : Nat) : Int))
    (valid : Valid ctx.original ctx.curve
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)))
    (normalized : RootNormalized
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)))
    (residue : Nat)
    (accepted : sourceRetryTrace ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      ⟨kernel, none⟩ = some residue)
    (odd : p % 2 = 1)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
      (residue : ZMod (2 * d + 1)) +
        (p : ZMod (2 * d + 1)) /
          (residue : ZMod (2 * d + 1)) := by
  haveI : (QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic := by
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  haveI : (QuadraticTwistCount.shortCurve
      (ctx.hom ctx.a) (ctx.hom (b : ZMod p))).IsElliptic := by
    simpa [homEq, aEq] using
      (inferInstance : (QuadraticTwistCount.shortCurve
        (a : K) (b : K)).IsElliptic)
  have checkedCurve : ctx.curve =
      SchoofTorsionRing.cubic ctx.a (b : ZMod p) := by
    simpa only [aEq] using curveEq
  have checkedDivides : kernel ∣
      (SchoofTorsionRing.shortCurve ctx.a (b : ZMod p)).preΨ
        ((2 * d + 1 : Nat) : Int) := by
    simpa only [aEq] using divides
  have identified :=
    SEAElkiesCheckedCyclicKernel.accepted_identifies_cyclic_kernel
      p ctx (b : ZMod p) checkedCurve d positive Fact.out
      kernel monic degree kernelLow nonempty leadingOne encoding
      checkedDivides valid normalized residue accepted
  have full : ∃ generator : (QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point,
      addOrderOf generator = 2 * d + 1 ∧
        kernel.map (algebraMap (ZMod p) K) =
          SEAElkiesCyclicKernel.cyclicKernel
            WeierstrassCurve.Affine.Point.xCoord generator d := by
    have identifiedHom := identified
    rw [homEq] at identifiedHom
    rw [aEq] at identifiedHom
    exact SEAElkiesAcceptedGeneratorCast.accepted_generator_cast
      p d a b kernel identifiedHom
  exact accepted_trace_of_full_kernel p a b ctx homEq aEq curveEq
    d positive kernel kernelLow nonempty leadingOne full valid normalized
    residue accepted odd distinct

set_option linter.style.haveILetI false in
/-- Replace the abstract odd division-factor premise by the hosts'
low-first manual polynomial-division receipt. The remaining premises
identify the checked retry machine and its encoded kernel array. -/
theorem accepted_checked_source_division_returns_trace
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (largeField : 3 < p)
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (ctx : Context p K)
    (homEq : ctx.hom = algebraMap (ZMod p) K)
    (aEq : ctx.a = (a : ZMod p))
    (curveEq : ctx.curve = SchoofTorsionRing.cubic
      (a : ZMod p) (b : ZMod p))
    (d : Nat) (positive : 0 < d)
    [Fact (Nat.Prime (2 * d + 1))]
    (kernel : Polynomial (ZMod p))
    (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (leadingOne : kernelLow.getLast nonempty = 1)
    (encoding : SchoofTorsionRing.fromCoefficients
      (kernelLow.dropLast.reverse.reverse ++ [1]) = kernel)
    (initial coefficients : List Int)
    (kernelEncoding : SchoofTorsionRing.fromCoefficients
      (SchoofIntBridge.castCoefficients p (initial ++ [1])) = kernel)
    (divisionReturned : SchoofDivisionSource.divisionPolynomial p a b
      (2 * d + 1) = some coefficients)
    (remainderZero :
      (SchoofIntBridge.sourceDivisionResult p initial coefficients
        1 1 (by simp)).2 = [])
    (valid : Valid ctx.original ctx.curve
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)))
    (normalized : RootNormalized
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)))
    (residue : Nat)
    (accepted : sourceRetryTrace ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      ⟨kernel, none⟩ = some residue)
    (odd : p % 2 = 1)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
      (residue : ZMod (2 * d + 1)) +
        (p : ZMod (2 * d + 1)) /
          (residue : ZMod (2 * d + 1)) := by
  have factor :=
    SEAElkiesSourceFactorAcceptance.source_checked_factor_divides
      p a b (2 * d + 1) largeField (by omega) (by omega)
      coefficients initial 1 1 divisionReturned (by simp)
      remainderZero
  have divides : kernel ∣
      (SchoofTorsionRing.shortCurve
        (a : ZMod p) (b : ZMod p)).preΨ
          ((2 * d + 1 : Nat) : Int) := by
    rw [← kernelEncoding]
    exact factor
  exact accepted_checked_retry_returns_trace p a b ctx homEq aEq
    curveEq d positive kernel monic degree kernelLow nonempty leadingOne
    encoding divides valid normalized residue accepted odd distinct

end Cryptopals.SEAElkiesCheckedAcceptedTrace
