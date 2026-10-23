import SEADirectOriginalKernel59
import SEANativeCanonicalAcceptance59

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! Accepted generic original-source arithmetic produces the actual
cyclic kernel and original signed Frobenius trace. The final endpoint's
only algorithmic premises are the actual eta root and acceptance of the
literal source proposal's inverse operations. -/
namespace Cryptopals.SEAOriginalAcceptedSource59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEAElkiesRationalKernel59 SEAElkiesProposalProgram59 SEAElkiesProposalGuards59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACanonicalLiteralKernel59
open SEACyclicKernelFrobenius59 SEAElkiesCyclicKernel SEADirectOriginalKernel59
open SEANativeCanonicalAcceptance59

theorem native_guards_nonzero_parameters {A F : Type*} [CommRing A] [Field F]
    (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A) (ell s : ℕ) (a b g : F)
    (accepted : Guards (stages (fieldArithmetic coefficients P) ell s a b g) g) :
    a≠0 ∧ b≠0 := by
  have four := accepted.four
  have six := accepted.six
  change -a/((3:ℕ):F)≠0 at four
  change -b/((2:ℕ):F)≠0 at six
  exact ⟨neg_ne_zero.mp (div_ne_zero_iff.mp four).1, neg_ne_zero.mp (div_ne_zero_iff.mp six).1⟩

variable (p : ℕ) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

theorem native_guarded_original_trace (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (f : Coefficients ell →+* ZMod p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic]
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Guards (stages (fieldArithmetic f (SEACompiledCanonicalKernel59.relation ell terms))
      ell (SEAEtaParameters.sourceS ell) a b x) x) :
    ∃ P : ((SchoofTorsionRing.shortCurve a b)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (nativeKernel f (SEACompiledCanonicalKernel59.relation ell terms) ell
        (SEAEtaParameters.sourceS ell) a b x).map (algebraMap (ZMod p) (Ω p))=
        cyclicKernel Point.xCoord P ((ell-1)/2) ∧
      ∃ scalar : ℤ, pointFrobenius p (SchoofTorsionRing.shortCurve a b) P=scalar • P ∧
        (scalar : ZMod ell)≠0 ∧
        ((SchoofTorsionRing.shortCurve a b).frobeniusTrace : ZMod ell)=
          (scalar : ZMod ell)+(p : ZMod ell)/(scalar : ZMod ell) := by
  have : NeZero (2:ZMod p) := ⟨mapped_small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  have : NeZero (3:ZMod p) := ⟨mapped_small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  have : (QuadraticTwistCount.shortCurve a b).IsElliptic := by
    change (SchoofTorsionRing.shortCurve a b).IsElliptic
    infer_instance
  obtain ⟨aNZ, bNZ⟩ := native_guards_nonzero_parameters f (SEACompiledCanonicalKernel59.relation ell terms)
    ell (SEAEtaParameters.sourceS ell) a b x accepted
  have canonicalAccepted := original_guards_imply_canonical_acceptance ell terms large f a b x
    (SEACanonicalCurveTransport59.short_curve_cubic_discriminant_nonzero a b) aNZ bNZ accepted
  have primitive : IsPrimitiveRoot (SEAEtaAnalyticTwists.rootUnit ell) ell := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [SEAEtaAnalyticTwists.root_unit_val] using
      SEAEtaAnalyticConjugates.root_primitive ell (by omega)
  exact accepted_direct_signed_trace p (SEAEtaAnalyticTwists.rootUnit ell) ell terms primitive large f a b x
    aNZ bNZ root canonicalAccepted

theorem accepted_literal_original_trace (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (admissible : ell+1<p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic]
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (RingHom.id (ZMod p))
      (genericProposal
        (expressionArithmetic (primeSpecialization p ell admissible) (SEACompiledCanonicalKernel59.relation ell terms))
        ell (SEAEtaParameters.sourceS ell) (.atom a) (.atom b) (.atom x)).b) :
    ∃ P : ((SchoofTorsionRing.shortCurve a b)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (nativeKernel (primeSpecialization p ell admissible) (SEACompiledCanonicalKernel59.relation ell terms) ell
        (SEAEtaParameters.sourceS ell) a b x).map (algebraMap (ZMod p) (Ω p))=
        cyclicKernel Point.xCoord P ((ell-1)/2) ∧
      ∃ scalar : ℤ, pointFrobenius p (SchoofTorsionRing.shortCurve a b) P=scalar • P ∧
        (scalar : ZMod ell)≠0 ∧
        ((SchoofTorsionRing.shortCurve a b).frobeniusTrace : ZMod ell)=
          (scalar : ZMod ell)+(p : ZMod ell)/(scalar : ZMod ell) := by
  apply native_guarded_original_trace p ell terms large (primeSpecialization p ell admissible) a b x root
  have guards := compiled_b_implies_native_guards (primeSpecialization p ell admissible)
    (RingHom.id (ZMod p)) (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
    (.atom a) (.atom b) (.atom x) accepted
  simpa only [RingHom.id_comp, value, RingHom.id_apply] using guards

end Cryptopals.SEAOriginalAcceptedSource59
