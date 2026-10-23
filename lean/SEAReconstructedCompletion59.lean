import SEAReconstructedRetry59
import SEACheckedRetryCompletion59

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! Completion and trace recovery for the literal original-curve eta
proposal and direct ODE kernel. All geometric, gcd, inverse, array, leaf,
comparison and retry-success obligations are derived. Proposal acceptance
and an actual eta root remain the explicit accepted-branch inputs. -/
namespace Cryptopals.SEAReconstructedCompletion59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SchoofSplitTermination SchoofComponentInvariant SchoofTorsionRing
open SEAElkiesInstantiatedCallbacks SEAElkiesArrayReification
open SEAElkiesCyclicKernel SEACyclicKernelFrobenius59
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEAElkiesProposalProgram59 SEACompiledCanonicalKernel59 SEACanonicalLiteralKernel59
open SEAOriginalAcceptedSource59 SEAInitialSourceChecks59 SEAReconstructedRetry59

theorem field_low_encoding (p : Nat) (K : (ZMod p)[X]) (monic : K.Monic) :
    fromCoefficients ((fieldCoefficients p K).dropLast ++ [1]) = K := by
  have decomposition := List.dropLast_append_getLast (field_low_nonempty p K)
  rw [field_low_leading_one p K monic] at decomposition
  rw [decomposition,fieldCoefficients_correct]

set_option linter.style.haveILetI false in
theorem accepted_literal_retry_completes (p d terms : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))] [DecidableEq (Ω p)]
    (positive : 0 < d) (admissible : 2*d+2 < p) (a b : Int) (x : ZMod p)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (root : (SEAEtaUniversalNewton59.fiber (2*d+1) terms
      (jInvariant (a : ZMod p) (b : ZMod p))).IsRoot x)
    (accepted : Good (RingHom.id (ZMod p))
      (genericProposal
        (expressionArithmetic (primeSpecialization p (2*d+1) admissible)
          (SEACompiledCanonicalKernel59.relation (2*d+1) terms))
        (2*d+1) (SEAEtaParameters.sourceS (2*d+1))
        (.atom (a : ZMod p)) (.atom (b : ZMod p)) (.atom x)).b)
    (python : Bool) :
    let K := nativeKernel (primeSpecialization p (2*d+1) admissible)
      (SEACompiledCanonicalKernel59.relation (2*d+1) terms) (2*d+1)
      (SEAEtaParameters.sourceS (2*d+1)) (a : ZMod p) (b : ZMod p) x
    ∃ ctx : Context p (Ω p), ctx.hom=algebraMap (ZMod p) (Ω p) ∧ ctx.original=K ∧
      ctx.curve=cubic (a : ZMod p) (b : ZMod p) ∧ ctx.a=(a : ZMod p) ∧ ctx.python=python ∧
      ∃ scalar : Fin (2*d+1), 0 < scalar.val ∧ eigenvalueRetry p d ctx K = some scalar.val ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2*d+1)) =
          (scalar.val : ZMod (2*d+1)) + (p : ZMod (2*d+1)) / (scalar.val : ZMod (2*d+1)) := by
  have : NeZero (2*d+1) := ⟨by omega⟩
  have : (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic := by
    change (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic
    infer_instance
  let f := primeSpecialization p (2*d+1) admissible
  let K := nativeKernel f (SEACompiledCanonicalKernel59.relation (2*d+1) terms) (2*d+1)
    (SEAEtaParameters.sourceS (2*d+1)) (a : ZMod p) (b : ZMod p) x
  obtain ⟨ctx,homEq,originalEq,curveEq,aEq,pythonEq,valid,normalized⟩ :=
    accepted_literal_source_context p (2*d+1) terms (by omega) admissible
      (a : ZMod p) (b : ZMod p) x root accepted python
  obtain ⟨P,order,kernel,_⟩ := accepted_literal_original_trace p (2*d+1) terms
    (by omega) admissible (a : ZMod p) (b : ZMod p) x root accepted
  have degreeShape : (2*d+1-1)/2=d := by omega
  rw [degreeShape] at kernel
  obtain ⟨generator,generatorOrder,full⟩ := original_generator_cast p d a b K ⟨P,order,kernel⟩
  have full' : ctx.original.map (algebraMap (ZMod p) (Ω p)) =
      cyclicKernel Point.xCoord generator d := by simpa only [originalEq] using full
  have monic := (native_kernel_monic_degree f (SEACompiledCanonicalKernel59.relation (2*d+1) terms)
    (2*d+1) (SEAEtaParameters.sourceS (2*d+1)) (a : ZMod p) (b : ZMod p) x).1
  have odd : p%2=1 := Nat.odd_iff.mp ((Fact.out : Nat.Prime p).odd_of_ne_two (by omega))
  have distinct : (p : ZMod (2*d+1)) ≠ 0 :=
    SEAAcceptedRationalKernel59.auxiliary_characteristic_excluded p (2*d+1) f
  refine ⟨ctx,homEq,originalEq,curveEq,aEq,pythonEq,?_⟩
  exact SEACheckedRetryCompletion59.actual_checked_retry_completes p d a b ctx homEq aEq curveEq
    positive odd distinct generator generatorOrder full' (fieldCoefficients p K)
    (field_low_nonempty p K) (field_low_leading_one p K monic)
    (by simpa only [originalEq] using field_low_encoding p K monic) ⟨K,none⟩ valid normalized

end Cryptopals.SEAReconstructedCompletion59
