import SEAAcceptedOriginalKernel59
import SEANativeKernelScale59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The directly computed original-curve kernel is the actual cyclic
kernel from finite-characteristic eta specialization. This removes the
separate rational-unscaling route from the source result. The canonical
inverse-acceptance premise is retained until its native guard bridge. -/
namespace Cryptopals.SEADirectOriginalKernel59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaRationalExpression59 SEAEtaCanonicalModel59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACanonicalLiteralKernel59
open SEANativeKernelScale59 SEAAcceptedOriginalKernel59 SEAUnscaledKernel59
open SEACyclicKernelFrobenius59 SEAElkiesCyclicKernel

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem specialized_unscale_is_direct {F : Type*} [Field F] [NeZero (2:F)] [NeZero (3:F)]
    (ell terms : ℕ) (f : Coefficients ell →+* F) (a b x : F)
    (smooth : cubicDiscriminant a b≠0) (aNonzero : a≠0) (bNonzero : b≠0) :
    unscale (coordinateScale a b) ((ell-1)/2) (specializedKernel ell terms f x (jInvariant a b))=
      nativeKernel f (SEACompiledCanonicalKernel59.relation ell terms) ell
        (SEAEtaParameters.sourceS ell) a b x := by
  exact canonical_native_kernel_unscale f (SEACompiledCanonicalKernel59.relation ell terms)
    ell (SEAEtaParameters.sourceS ell) a b x smooth aNonzero bNonzero

variable (p : ℕ) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

theorem accepted_direct_kernel (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f (jInvariant a b)) x)
      (branchWitness ell terms)) :
    ∃ P : ((SchoofTorsionRing.shortCurve a b)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (nativeKernel f (SEACompiledCanonicalKernel59.relation ell terms) ell
        (SEAEtaParameters.sourceS ell) a b x).map (algebraMap (ZMod p) (Ω p))=
        cyclicKernel Point.xCoord P ((ell-1)/2) := by
  have : NeZero (2:ZMod p) := ⟨mapped_small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  have : NeZero (3:ZMod p) := ⟨mapped_small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  have : (QuadraticTwistCount.shortCurve a b).IsElliptic := by
    change (SchoofTorsionRing.shortCurve a b).IsElliptic
    infer_instance
  obtain ⟨P, order, kernel⟩ := accepted_original_kernel p zeta ell terms primitive large f a b x
    aNonzero bNonzero root accepted
  rw [specialized_unscale_is_direct ell terms f a b x
    (SEACanonicalCurveTransport59.short_curve_cubic_discriminant_nonzero a b) aNonzero bNonzero] at kernel
  exact ⟨P, order, kernel⟩

theorem accepted_direct_signed_trace (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f (jInvariant a b)) x)
      (branchWitness ell terms)) :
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
  obtain ⟨P, order, kernel, scalar, eigen, nonzero, trace⟩ :=
    accepted_original_signed_trace p zeta ell terms primitive large f a b x aNonzero bNonzero root accepted
  rw [specialized_unscale_is_direct ell terms f a b x
    (SEACanonicalCurveTransport59.short_curve_cubic_discriminant_nonzero a b) aNonzero bNonzero] at kernel
  exact ⟨P, order, kernel, scalar, eigen, nonzero, trace⟩

theorem accepted_direct_trace (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (admissible : ell+1<p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom
      (Polynomial.eval₂RingHom (primeSpecialization p ell admissible) (jInvariant a b)) x)
      (branchWitness ell terms)) :
    ∃ P : ((SchoofTorsionRing.shortCurve a b)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (nativeKernel (primeSpecialization p ell admissible) (SEACompiledCanonicalKernel59.relation ell terms) ell
        (SEAEtaParameters.sourceS ell) a b x).map (algebraMap (ZMod p) (Ω p))=
        cyclicKernel Point.xCoord P ((ell-1)/2) ∧
      ∃ scalar : ℤ, pointFrobenius p (SchoofTorsionRing.shortCurve a b) P=scalar • P ∧
        (scalar : ZMod ell)≠0 ∧
        ((SchoofTorsionRing.shortCurve a b).frobeniusTrace : ZMod ell)=
          (scalar : ZMod ell)+(p : ZMod ell)/(scalar : ZMod ell) := by
  have primitive : IsPrimitiveRoot (SEAEtaAnalyticTwists.rootUnit ell) ell := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [SEAEtaAnalyticTwists.root_unit_val] using
      SEAEtaAnalyticConjugates.root_primitive ell (by omega)
  exact accepted_direct_signed_trace p (SEAEtaAnalyticTwists.rootUnit ell) ell terms primitive
    large (primeSpecialization p ell admissible) a b x aNonzero bNonzero root accepted

end Cryptopals.SEADirectOriginalKernel59
