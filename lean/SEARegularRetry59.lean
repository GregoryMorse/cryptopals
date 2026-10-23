import SEARegularOriginalKernel59
import SEAReconstructedBounded59

set_option autoImplicit false
set_option maxHeartbeats 2800000

/-! All initial gcd checks and the complete signed retry follow for the
regular original-curve kernel. The finite 4d-1 bound includes unsuccessful
parent scans; there is no returned-eigenvalue or no-failure premise. -/
namespace Cryptopals.SEARegularRetry59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SchoofSplitTermination SchoofComponentInvariant SchoofTorsionRing
open SEAElkiesInstantiatedCallbacks SEAElkiesArrayReification
open SEAElkiesCyclicKernel SEACyclicKernelFrobenius59
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEAEtaRationalDirection59 SEARegularCompiledKernel59 SEARegularCyclicKernel59
open SEAInitialKernelGuards59 SEAInitialSourceChecks59 SEAReconstructedRetry59
open SEAReconstructedCompletion59 SEACheckedRetryBudget59 SEAReconstructedBounded59

theorem regular_initial_guards (p ell terms : Nat)
    [Fact (Nat.Prime p)] [NeZero ell] [Fact (Nat.Prime ell)] [DecidableEq (Ω p)]
    (zeta : Complexˣ) (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNZ : a≠0) (bNZ : b≠0)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (evaluation f x (jInvariant a b)) (branchWitness ell terms)) :
    let K := SEARegularOriginalKernel59.nativeKernel ell terms f a b x
    K.Monic ∧ K.natDegree=(ell-1)/2 ∧ 0<K.natDegree ∧
      K∣(SchoofTorsionRing.shortCurve a b).preΨ (ell:Int) ∧ Squarefree K ∧ IsCoprime (cubic a b) K := by
  let K := SEARegularOriginalKernel59.nativeKernel ell terms f a b x
  have : NeZero (2:ZMod p) := ⟨small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  have : NeZero (3:ZMod p) := ⟨small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  have : (QuadraticTwistCount.shortCurve a b).IsElliptic := by
    change (SchoofTorsionRing.shortCurve a b).IsElliptic
    infer_instance
  obtain ⟨P,order,encoding⟩ := SEARegularOriginalKernel59.accepted_original_kernel p zeta ell terms primitive large
    f a b x aNZ bNZ root accepted
  obtain ⟨monic,degree⟩ := SEARegularOriginalKernel59.native_kernel_monic_degree ell terms f a b x
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d,h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  have divides : K∣(SchoofTorsionRing.shortCurve a b).preΨ (ell:Int) := by
    have actual := base_cyclic_factor_divides a b P ((ell-1)/2) (order.trans shape) K monic encoding
    rwa [← shape] at actual
  have ellNZ := small_integer_nonzero ell f ell (by omega) (by omega)
  exact ⟨monic,degree,by rw [degree]; omega,divides,
    division_factor_squarefree _ ell ellNZ K divides,
    odd_division_factor_cubic_coprime a b (SEACanonicalCurveTransport59.short_curve_cubic_discriminant_nonzero a b)
      ell ((Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)) K divides⟩

set_option linter.style.haveILetI false in
theorem accepted_regular_retry_bounded (p d terms : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))] [DecidableEq (Ω p)]
    (positive : 0<d) (admissible : 2*d+2<p) (a b : Int) (x : ZMod p)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (aNZ : (a:ZMod p)≠0) (bNZ : (b:ZMod p)≠0)
    (root : (SEAEtaUniversalNewton59.fiber (2*d+1) terms (jInvariant (a:ZMod p) (b:ZMod p))).IsRoot x)
    (accepted : Good (evaluation (primeSpecialization p (2*d+1) admissible) x (jInvariant (a:ZMod p) (b:ZMod p)))
      (branchWitness (2*d+1) terms)) (python : Bool) :
    let K := SEARegularOriginalKernel59.nativeKernel (2*d+1) terms (primeSpecialization p (2*d+1) admissible)
      (a:ZMod p) (b:ZMod p) x
    ∃ ctx : Context p (Ω p), ctx.hom=algebraMap (ZMod p) (Ω p) ∧ ctx.original=K ∧
      ctx.curve=cubic (a:ZMod p) (b:ZMod p) ∧ ctx.a=(a:ZMod p) ∧ ctx.python=python ∧
      eigenvalueAttempts p d ctx K≤4*d-1 ∧
      ∃ scalar : Fin (2*d+1), 0<scalar.val ∧ eigenvalueRetry p d ctx K=some scalar.val ∧
        (SchoofGeneralFrobenius.actualTrace p a b:ZMod (2*d+1))=
          (scalar.val:ZMod (2*d+1))+(p:ZMod (2*d+1))/(scalar.val:ZMod (2*d+1)) := by
  have : NeZero (2*d+1) := ⟨by omega⟩
  have : (SchoofTorsionRing.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic := by
    change (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic
    infer_instance
  let f := primeSpecialization p (2*d+1) admissible
  let K := SEARegularOriginalKernel59.nativeKernel (2*d+1) terms f (a:ZMod p) (b:ZMod p) x
  have primitive : IsPrimitiveRoot (SEAEtaAnalyticTwists.rootUnit (2*d+1)) (2*d+1) := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [SEAEtaAnalyticTwists.root_unit_val] using SEAEtaAnalyticConjugates.root_primitive (2*d+1) (by omega)
  obtain ⟨monic,degree,degreePositive,_,squarefree,coprime⟩ := regular_initial_guards p (2*d+1) terms
    (SEAEtaAnalyticTwists.rootUnit (2*d+1)) primitive (by omega) f (a:ZMod p) (b:ZMod p) x aNZ bNZ root accepted
  have twoNZ : (2:Ω p)≠0 := small_integer_nonzero (2*d+1) ((algebraMap (ZMod p) (Ω p)).comp f) 2 (by omega) (by omega)
  obtain ⟨ctx,homEq,originalEq,curveEq,aEq,pythonEq,valid,normalized⟩ :=
    reconstructed_kernel_supplies_context p (a:ZMod p) (b:ZMod p) K monic degreePositive squarefree coprime twoNZ python
  obtain ⟨P,order,kernelP⟩ := SEARegularOriginalKernel59.accepted_original_kernel p
    (SEAEtaAnalyticTwists.rootUnit (2*d+1)) (2*d+1) terms primitive (by omega) f (a:ZMod p) (b:ZMod p) x aNZ bNZ root accepted
  have degreeShape : (2*d+1-1)/2=d := by omega
  rw [degreeShape] at kernelP
  obtain ⟨generator,generatorOrder,full⟩ := original_generator_cast p d a b K ⟨P,order,kernelP⟩
  have full' : ctx.original.map (algebraMap (ZMod p) (Ω p))=cyclicKernel Point.xCoord generator d := by
    simpa only [originalEq] using full
  have odd : p%2=1 := Nat.odd_iff.mp ((Fact.out : Nat.Prime p).odd_of_ne_two (by omega))
  have distinct : (p:ZMod (2*d+1))≠0 := SEAAcceptedRationalKernel59.auxiliary_characteristic_excluded p (2*d+1) f
  have completed := SEACheckedRetryCompletion59.actual_checked_retry_completes p d a b ctx homEq aEq curveEq
    positive odd distinct generator generatorOrder full' (fieldCoefficients p K) (field_low_nonempty p K)
    (field_low_leading_one p K monic) (by simpa only [originalEq] using field_low_encoding p K monic)
    ⟨K,none⟩ valid normalized
  have bound := initial_checked_attempts_le_four_degree p d ctx (fieldCoefficients p K) (field_low_nonempty p K)
    (by simpa only [originalEq] using monic) (by simpa only [originalEq] using degreePositive)
  refine ⟨ctx,homEq,originalEq,curveEq,aEq,pythonEq,?_,completed⟩
  have degreeK : K.natDegree=d := degree.trans degreeShape
  simpa only [eigenvalueAttempts,originalEq,degreeK] using bound

end Cryptopals.SEARegularRetry59
