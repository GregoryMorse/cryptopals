import SEAOriginalAcceptedSource59
import SEAElkiesKernelIdentification
import SchoofComponentSplit
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.MulByInt.DivisionPolynomialSeparable

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! A genuinely reconstructed generic eta kernel passes the mathematical
initial scan guards: exact odd-division factor, squarefree, and coprime to
the curve cubic. No successful gcd or factor-check premise is supplied. -/
namespace Cryptopals.SEAInitialKernelGuards59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEAElkiesProposalProgram59 SEACompiledCanonicalKernel59 SEACanonicalLiteralKernel59
open SEAElkiesCyclicKernel SEACyclicKernelFrobenius59 SEAAcceptedOriginalKernel59
open SEAOriginalAcceptedSource59

theorem base_cyclic_factor_divides {F : Type*} [Field F]
    {E : Type} [Field E] [DecidableEq E] [Algebra F E] (a b : F)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic]
    (P : ((SchoofTorsionRing.shortCurve a b)⁄E).toAffine.Point) (d : ℕ)
    (order : addOrderOf P=2*d+1) (K : F[X]) (monic : K.Monic)
    (encoding : K.map (algebraMap F E)=cyclicKernel Point.xCoord P d) :
    K ∣ (SchoofTorsionRing.shortCurve a b).preΨ ((2*d+1:ℕ):ℤ) := by
  let W := SchoofTorsionRing.shortCurve a b
  have curveEq : W⁄E=SchoofTorsionRing.shortCurve (algebraMap F E a) (algebraMap F E b) :=
    base_short_curve a b
  have : (QuadraticTwistCount.shortCurve (algebraMap F E a) (algebraMap F E b)).IsElliptic := by
    change (SchoofTorsionRing.shortCurve (algebraMap F E a) (algebraMap F E b)).IsElliptic
    rw [← curveEq]
    infer_instance
  let property (curve : WeierstrassCurve E) : Prop :=
    ∀ Q : curve.toAffine.Point, addOrderOf Q=2*d+1 →
      cyclicKernel Point.xCoord Q d ∣ curve.preΨ ((2*d+1:ℕ):ℤ)
  have literal : property (SchoofTorsionRing.shortCurve (algebraMap F E a) (algebraMap F E b)) := by
    intro Q qOrder
    exact SEAElkiesKernelIdentification.cyclic_kernel_divides_psi _ _ Q d qOrder
  have onBaseChange : property (W⁄E) := Eq.mpr (congrArg property curveEq) literal
  have mapped := onBaseChange P order
  rw [← encoding] at mapped
  change K.map (algebraMap F E) ∣ (W.map (algebraMap F E)).preΨ ((2*d+1:ℕ):ℤ) at mapped
  rw [WeierstrassCurve.map_preΨ] at mapped
  exact (Polynomial.map_dvd_map (algebraMap F E) (algebraMap F E).injective monic).mp mapped

theorem division_factor_squarefree {F : Type*} [Field F] (W : WeierstrassCurve F)
    [W.IsElliptic] (ell : ℕ) (primeToField : (ell:F)≠0) (K : F[X])
    (divides : K∣W.preΨ (ell:ℤ)) : Squarefree K := by
  have integerNZ : ((ell:ℤ):F)≠0 := by simpa only [Int.cast_natCast] using primeToField
  exact (WeierstrassCurve.separable_preΨ W integerNZ).squarefree.squarefree_of_dvd divides

theorem odd_division_factor_cubic_coprime {F : Type*} [Field F] (a b : F)
    (smooth : cubicDiscriminant a b≠0) (ell : ℕ) (odd : Odd ell) (K : F[X])
    (divides : K∣(SchoofTorsionRing.shortCurve a b).preΨ (ell:ℤ)) :
    IsCoprime (SchoofTorsionRing.cubic a b) K := by
  have coprime : IsCoprime (SchoofTorsionRing.cubic a b)
      ((SchoofTorsionRing.shortCurve a b).preΨ (ell:ℤ)) := by
    simpa only [WeierstrassCurve.preΨ_ofNat] using
      SchoofComponentSplit.cubic_odd_prePsi_isCoprime a b smooth ell odd
  exact coprime.of_isCoprime_of_dvd_right divides

theorem accepted_literal_kernel_guards (p ell terms : ℕ)
    [Fact (Nat.Prime p)] [NeZero ell] [Fact (Nat.Prime ell)] [DecidableEq (Ω p)]
    (large : 2<ell) (admissible : ell+1<p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic]
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (RingHom.id (ZMod p))
      (genericProposal
        (expressionArithmetic (primeSpecialization p ell admissible) (SEACompiledCanonicalKernel59.relation ell terms))
        ell (SEAEtaParameters.sourceS ell) (.atom a) (.atom b) (.atom x)).b) :
    let K := nativeKernel (primeSpecialization p ell admissible) (SEACompiledCanonicalKernel59.relation ell terms)
      ell (SEAEtaParameters.sourceS ell) a b x
    K.Monic ∧ K.natDegree=(ell-1)/2 ∧ 0<K.natDegree ∧
      K∣(SchoofTorsionRing.shortCurve a b).preΨ (ell:ℤ) ∧ Squarefree K ∧
      IsCoprime (SchoofTorsionRing.cubic a b) K := by
  let f := primeSpecialization p ell admissible
  let K := nativeKernel f (SEACompiledCanonicalKernel59.relation ell terms)
    ell (SEAEtaParameters.sourceS ell) a b x
  have : NeZero (2:ZMod p) := ⟨SEACompiledSourceCurve59.mapped_small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  have : NeZero (3:ZMod p) := ⟨SEACompiledSourceCurve59.mapped_small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  have : (QuadraticTwistCount.shortCurve a b).IsElliptic := by
    change (SchoofTorsionRing.shortCurve a b).IsElliptic
    infer_instance
  obtain ⟨P, order, encoding, _⟩ := accepted_literal_original_trace p ell terms large admissible a b x root accepted
  obtain ⟨monic, degree⟩ := native_kernel_monic_degree f (SEACompiledCanonicalKernel59.relation ell terms)
    ell (SEAEtaParameters.sourceS ell) a b x
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  have divides : K∣(SchoofTorsionRing.shortCurve a b).preΨ (ell:ℤ) := by
    have actual := base_cyclic_factor_divides a b P ((ell-1)/2) (order.trans shape) K monic encoding
    rwa [← shape] at actual
  have ellNZ : (ell:ZMod p)≠0 := SEACompiledSourceCurve59.mapped_small_integer_nonzero ell f ell (by omega) (by omega)
  refine ⟨monic, degree, by rw [degree]; omega, divides,
    division_factor_squarefree _ ell ellNZ K divides, ?_⟩
  exact odd_division_factor_cubic_coprime a b
    (SEACanonicalCurveTransport59.short_curve_cubic_discriminant_nonzero a b) ell
    ((Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)) K divides

end Cryptopals.SEAInitialKernelGuards59
