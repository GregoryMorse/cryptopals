import SEAInitialSourceChecks59
import SEAElkiesCheckedAcceptedTrace

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! Instantiate the actual checked retry with the reconstructed eta
kernel and the context derived from its initial gcd guards. Soundness
now needs only a returned scalar, rather than supplied geometric, array,
leaf, addition or comparison receipts. Completion is proved separately. -/
namespace Cryptopals.SEAReconstructedRetry59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SchoofSplitTermination SchoofComponentInvariant SchoofTorsionRing
open SEAElkiesInstantiatedCallbacks SEAElkiesTotalCallbacks SEAElkiesPureGuards
open SEAElkiesSourceControlFlow SEAElkiesHostRetryReturn SEAElkiesArrayReification
open SEAElkiesReachedTrajectory SEAElkiesCyclicKernel SEACyclicKernelFrobenius59
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEAElkiesProposalProgram59 SEACompiledCanonicalKernel59 SEACanonicalLiteralKernel59
open SEAOriginalAcceptedSource59 SEAInitialSourceChecks59

theorem field_low_nonempty (p : ℕ) (K : (ZMod p)[X]) : fieldCoefficients p K≠[] := by
  intro empty
  have length := fieldCoefficients_length p K
  rw [empty] at length
  simp at length

theorem field_low_leading_one (p : ℕ) (K : (ZMod p)[X]) (monic : K.Monic) :
    (fieldCoefficients p K).getLast (field_low_nonempty p K)=1 := by
  have fits : K.natDegree<(fieldCoefficients p K).length := by
    rw [fieldCoefficients_length]
    omega
  have atDegree : (fieldCoefficients p K)[K.natDegree]'fits=1 := by
    simp only [fieldCoefficients, List.getElem_ofFn, monic.coeff_natDegree]
  simpa [List.getLast_eq_getElem, fieldCoefficients_length] using atDegree

noncomputable def eigenvalueRetry (p d : ℕ) [Fact (Nat.Prime p)]
    (ctx : Context p (Ω p)) (K : (ZMod p)[X]) : Option ℕ :=
  sourceRetryTrace ctx.curve
    (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
      (fun child index => kernelCall p ctx.curve child ctx.a
        (fieldCoefficients p K) (field_low_nonempty p K) index.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child index => advance p ctx child index.val)) ⟨K,none⟩

theorem original_generator_cast (p d : ℕ) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : ℤ) (K : (ZMod p)[X])
    (full : ∃ P : ((SchoofTorsionRing.shortCurve (a:ZMod p) (b:ZMod p))⁄(Ω p)).toAffine.Point,
      addOrderOf P=2*d+1 ∧ K.map (algebraMap (ZMod p) (Ω p))=cyclicKernel Point.xCoord P d) :
    ∃ P : (QuadraticTwistCount.shortCurve (a:Ω p) (b:Ω p)).Point,
      addOrderOf P=2*d+1 ∧ K.map (algebraMap (ZMod p) (Ω p))=cyclicKernel Point.xCoord P d := by
  change (∃ P : ((QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p))⁄(Ω p)).Point,
    addOrderOf P=2*d+1 ∧ K.map (algebraMap (ZMod p) (Ω p))=cyclicKernel Point.xCoord P d) at full
  rw [SchoofFrobeniusTransport.prime_curve_baseChange] at full
  exact full

theorem accepted_literal_retry_sound (p d terms : ℕ)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))] [DecidableEq (Ω p)]
    (positive : 0<d) (admissible : 2*d+2<p) (a b : ℤ) (x : ZMod p)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (root : (SEAEtaUniversalNewton59.fiber (2*d+1) terms (jInvariant (a:ZMod p) (b:ZMod p))).IsRoot x)
    (accepted : Good (RingHom.id (ZMod p))
      (genericProposal
        (expressionArithmetic (primeSpecialization p (2*d+1) admissible)
          (SEACompiledCanonicalKernel59.relation (2*d+1) terms))
        (2*d+1) (SEAEtaParameters.sourceS (2*d+1)) (.atom (a:ZMod p)) (.atom (b:ZMod p)) (.atom x)).b)
    (python : Bool) :
    let K := nativeKernel (primeSpecialization p (2*d+1) admissible)
      (SEACompiledCanonicalKernel59.relation (2*d+1) terms) (2*d+1)
      (SEAEtaParameters.sourceS (2*d+1)) (a:ZMod p) (b:ZMod p) x
    ∃ ctx : Context p (Ω p), ctx.hom=algebraMap (ZMod p) (Ω p) ∧ ctx.original=K ∧
      ctx.curve=cubic (a:ZMod p) (b:ZMod p) ∧ ctx.a=(a:ZMod p) ∧ ctx.python=python ∧
      ∀ scalar : ℕ, eigenvalueRetry p d ctx K=some scalar →
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2*d+1))=
          (scalar:ZMod (2*d+1))+(p:ZMod (2*d+1))/(scalar:ZMod (2*d+1)) := by
  have : NeZero (2*d+1) := ⟨by omega⟩
  have : (SchoofTorsionRing.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic := by
    change (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic
    infer_instance
  let f := primeSpecialization p (2*d+1) admissible
  let K := nativeKernel f (SEACompiledCanonicalKernel59.relation (2*d+1) terms) (2*d+1)
    (SEAEtaParameters.sourceS (2*d+1)) (a:ZMod p) (b:ZMod p) x
  obtain ⟨ctx, homEq, originalEq, curveEq, aEq, pythonEq, valid, normalized⟩ :=
    accepted_literal_source_context p (2*d+1) terms (by omega) admissible
      (a:ZMod p) (b:ZMod p) x root accepted python
  obtain ⟨P, order, kernel, _⟩ := accepted_literal_original_trace p (2*d+1) terms
    (by omega) admissible (a:ZMod p) (b:ZMod p) x root accepted
  have degreeShape : (2*d+1-1)/2=d := by omega
  rw [degreeShape] at kernel
  have full := original_generator_cast p d a b K ⟨P,order,kernel⟩
  have monic := (native_kernel_monic_degree f (SEACompiledCanonicalKernel59.relation (2*d+1) terms)
    (2*d+1) (SEAEtaParameters.sourceS (2*d+1)) (a:ZMod p) (b:ZMod p) x).1
  have odd : p%2=1 := by
    have odd := (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
    exact Nat.odd_iff.mp odd
  have distinct : (p:ZMod (2*d+1))≠0 := SEAAcceptedRationalKernel59.auxiliary_characteristic_excluded p (2*d+1) f
  refine ⟨ctx,homEq,originalEq,curveEq,aEq,pythonEq,?_⟩
  intro scalar returned
  exact SEAElkiesCheckedAcceptedTrace.accepted_trace_of_full_kernel p a b ctx homEq aEq curveEq
    d positive K (fieldCoefficients p K) (field_low_nonempty p K) (field_low_leading_one p K monic)
    full valid normalized scalar returned odd distinct

end Cryptopals.SEAReconstructedRetry59
