import SEAReconstructedCompletion59
import SEACheckedRetryBudget59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The accepted original-host kernel's complete signed retry has a
concrete finite budget: at most 4d-1 component attempts, including failed
parent scans. The result is the true trace and exhaustion is impossible
within this proved budget. This does not cover upstream rejected proposals. -/
namespace Cryptopals.SEAReconstructedBounded59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SchoofSplitTermination SchoofComponentInvariant SchoofTorsionRing
open SEAElkiesInstantiatedCallbacks SEAElkiesArrayReification
open SEAElkiesCyclicKernel SEACyclicKernelFrobenius59
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEAElkiesProposalProgram59 SEACompiledCanonicalKernel59 SEACanonicalLiteralKernel59
open SEAReconstructedRetry59 SEAReconstructedCompletion59 SEACheckedRetryBudget59

noncomputable def eigenvalueAttempts (p d : Nat) [Fact (Nat.Prime p)]
    (ctx : Context p (Ω p)) (K : (ZMod p)[X]) : Nat :=
  SchoofSplitComplexity.attempts ctx.curve
    (checkedAttempt p d ctx (fieldCoefficients p K) (field_low_nonempty p K)) ⟨K,none⟩

set_option linter.style.haveILetI false in
theorem accepted_literal_retry_bounded (p d terms : Nat)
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
      eigenvalueAttempts p d ctx K ≤ 4*d-1 ∧
      ∃ scalar : Fin (2*d+1), 0 < scalar.val ∧ eigenvalueRetry p d ctx K = some scalar.val ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2*d+1)) =
          (scalar.val : ZMod (2*d+1)) + (p : ZMod (2*d+1)) / (scalar.val : ZMod (2*d+1)) := by
  have : NeZero (2*d+1) := ⟨by omega⟩
  let f := primeSpecialization p (2*d+1) admissible
  let K := nativeKernel f (SEACompiledCanonicalKernel59.relation (2*d+1) terms) (2*d+1)
    (SEAEtaParameters.sourceS (2*d+1)) (a : ZMod p) (b : ZMod p) x
  obtain ⟨ctx,homEq,originalEq,curveEq,aEq,pythonEq,completed⟩ :=
    accepted_literal_retry_completes p d terms positive admissible a b x root accepted python
  change ctx.original = K at originalEq
  obtain ⟨monic,degree⟩ := native_kernel_monic_degree f
    (SEACompiledCanonicalKernel59.relation (2*d+1) terms) (2*d+1)
    (SEAEtaParameters.sourceS (2*d+1)) (a : ZMod p) (b : ZMod p) x
  have degreeK : K.natDegree = d := degree.trans (by omega)
  have monicCtx : ctx.original.Monic := by simpa only [originalEq] using monic
  have positiveCtx : 0 < ctx.original.natDegree := by simpa only [originalEq,degreeK] using positive
  have bound := initial_checked_attempts_le_four_degree p d ctx
    (fieldCoefficients p K) (field_low_nonempty p K) monicCtx positiveCtx
  refine ⟨ctx,homEq,originalEq,curveEq,aEq,pythonEq,?_,completed⟩
  simpa only [eigenvalueAttempts,originalEq,degreeK] using bound

end Cryptopals.SEAReconstructedBounded59
