import SEAInitialKernelGuards59
import SEAElkiesSourceContext
import SEAElkiesArrayReification

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Mathematical kernel guards force the literal derivative/cubic gcd
arrays to return [1]. Reify the real low-first kernel, then construct the
checked split/compare context without a supplied successful guard receipt. -/
namespace Cryptopals.SEAInitialSourceChecks59

open Polynomial SchoofTorsionRing SchoofIntBridge SchoofIntegerCertificate
open SEAElkiesArrayReification SEAElkiesSourceContext SEAElkiesInstantiatedCallbacks
open SchoofComponentInvariant SchoofSplitTermination SEAElkiesReachedTrajectory
open SEACyclicKernelFrobenius59 SEAInitialKernelGuards59
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEAElkiesProposalProgram59 SEACompiledCanonicalKernel59 SEACanonicalLiteralKernel59

theorem reconstructed_kernel_source_checks (p : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) (K : (ZMod p)[X]) (monic : K.Monic)
    (squarefree : Squarefree K) (coprime : IsCoprime (cubic a b) K) :
    let initial := monicInitial p K
    let curveArray := integerCoefficients p (cubic a b)
    sourceMonicGcd p (normalizeFieldArray p (integerDerivative p (initial++[1]))) (initial++[1])=[1] ∧
      sourceMonicGcd p curveArray (initial++[1])=[1] := by
  let initial := monicInitial p K
  have encoding : fromCoefficients (castCoefficients p (initial++[1]))=K := monicInitial_correct p K monic
  constructor
  · apply SchoofDerivativeCheck.squarefree_derivative_source_gcd p initial
    rwa [encoding]
  · apply sourceMonicGcd_eq_one_of_gcd_isUnit
    apply EuclideanDomain.gcd_isUnit_iff.mpr
    rw [encoding, integerCoefficients_correct]
    exact coprime.symm

theorem reconstructed_kernel_supplies_context (p : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) (K : (ZMod p)[X]) (monic : K.Monic) (positive : 0<K.natDegree)
    (squarefree : Squarefree K) (coprime : IsCoprime (cubic a b) K)
    (twoNZ : (2:Ω p)≠0) (python : Bool) :
    ∃ ctx : Context p (Ω p), ctx.hom=algebraMap (ZMod p) (Ω p) ∧ ctx.original=K ∧
      ctx.curve=cubic a b ∧ ctx.a=a ∧ ctx.python=python ∧
      Valid ctx.original ctx.curve (⟨K,none⟩ : RuntimeComponent (ZMod p)) ∧
      RootNormalized (⟨K,none⟩ : RuntimeComponent (ZMod p)) := by
  let initial := monicInitial p K
  let curveArray := integerCoefficients p (cubic a b)
  have initialPositive : 0 < initial.length := by
    rw [monicInitial_length]
    exact positive
  have encoding : fromCoefficients (castCoefficients p (initial++[1]))=K := monicInitial_correct p K monic
  obtain ⟨derivativePassed, cubicPassed⟩ := reconstructed_kernel_source_checks p a b K monic squarefree coprime
  have context := source_checks_supply_context p (algebraMap (ZMod p) (Ω p)) twoNZ a b python
    initial curveArray initialPositive (integerCoefficients_correct p (cubic a b)) derivativePassed cubicPassed
  simpa only [encoding] using context

theorem accepted_literal_source_context (p ell terms : ℕ)
    [Fact (Nat.Prime p)] [NeZero ell] [Fact (Nat.Prime ell)] [DecidableEq (Ω p)]
    (large : 2<ell) (admissible : ell+1<p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic]
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (RingHom.id (ZMod p))
      (genericProposal
        (expressionArithmetic (primeSpecialization p ell admissible) (SEACompiledCanonicalKernel59.relation ell terms))
        ell (SEAEtaParameters.sourceS ell) (.atom a) (.atom b) (.atom x)).b)
    (python : Bool) :
    let K := nativeKernel (primeSpecialization p ell admissible) (SEACompiledCanonicalKernel59.relation ell terms)
      ell (SEAEtaParameters.sourceS ell) a b x
    ∃ ctx : Context p (Ω p), ctx.hom=algebraMap (ZMod p) (Ω p) ∧ ctx.original=K ∧
      ctx.curve=cubic a b ∧ ctx.a=a ∧ ctx.python=python ∧
      Valid ctx.original ctx.curve (⟨K,none⟩ : RuntimeComponent (ZMod p)) ∧
      RootNormalized (⟨K,none⟩ : RuntimeComponent (ZMod p)) := by
  obtain ⟨monic, _, positive, _, squarefree, coprime⟩ :=
    accepted_literal_kernel_guards p ell terms large admissible a b x root accepted
  have twoNZ : (2:Ω p)≠0 := SEACompiledSourceCurve59.mapped_small_integer_nonzero ell
    ((algebraMap (ZMod p) (Ω p)).comp (primeSpecialization p ell admissible)) 2 (by omega) (by omega)
  exact reconstructed_kernel_supplies_context p a b _ monic positive squarefree coprime twoNZ python

end Cryptopals.SEAInitialSourceChecks59
