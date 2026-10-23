import SEAAcceptedRationalKernel59
import SEAUnscaledKernel59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! Bring an accepted eta kernel back to the original curve before
recovering the signed trace. No prime-field square root, rational torsion
generator or equality of the canonical and original Frobenius traces is
assumed. The polynomial uses only the rational x-coordinate scale. -/
namespace Cryptopals.SEAAcceptedOriginalKernel59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaRationalExpression59 SEAEtaExpressionNaturality59
open SEAEtaCanonicalModel59 SEACanonicalCurveTransport59 SEAUnscaledKernel59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEACompiledRecoveryAcceptance59 SEACompiledKernelNaturality59
open SEAAcceptedRationalKernel59 SEACyclicKernelFrobenius59 SEAElkiesCyclicKernel

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem base_short_curve {F E : Type*} [Field F] [Field E] [Algebra F E] (a b : F) :
    (SchoofTorsionRing.shortCurve a b)⁄E=SchoofTorsionRing.shortCurve
      (algebraMap F E a) (algebraMap F E b) := by
  simp [SchoofTorsionRing.shortCurve, WeierstrassCurve.baseChange, WeierstrassCurve.map]

theorem map_j_invariant {F E : Type*} [Field F] [Field E] (f : F →+* E) (a b : F) :
    f (jInvariant a b)=jInvariant (f a) (f b) := by
  simp only [jInvariant, cubicDiscriminant, map_div₀, map_mul, map_add, map_pow, map_ofNat]

theorem map_coordinate_scale {F E : Type*} [Field F] [Field E] (f : F →+* E) (a b : F) :
    f (coordinateScale a b)=coordinateScale (f a) (f b) := by
  simp only [coordinateScale, map_div₀, map_mul, map_ofNat]

variable (p : ℕ) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

theorem accepted_original_kernel (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f (jInvariant a b)) x)
      (branchWitness ell terms)) :
    ∃ P : ((SchoofTorsionRing.shortCurve a b)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (unscale (coordinateScale a b) ((ell-1)/2)
        (specializedKernel ell terms f x (jInvariant a b))).map (algebraMap (ZMod p) (Ω p))=
        cyclicKernel Point.xCoord P ((ell-1)/2) := by
  let embed : ZMod p →+* Ω p := algebraMap (ZMod p) (Ω p)
  let f' := embed.comp f
  let a' := embed a
  let b' := embed b
  have : NeZero (2:Ω p) := ⟨mapped_small_integer_nonzero ell f' 2 (by omega) (by omega)⟩
  have : NeZero (3:Ω p) := ⟨mapped_small_integer_nonzero ell f' 3 (by omega) (by omega)⟩
  have aNZ : a'≠0 := by
    intro zero
    exact aNonzero (embed.injective (by simpa only [map_zero] using zero))
  have bNZ : b'≠0 := by
    intro zero
    exact bNonzero (embed.injective (by simpa only [map_zero] using zero))
  have : (QuadraticTwistCount.shortCurve a' b').IsElliptic := by
    change (SchoofTorsionRing.shortCurve (embed a) (embed b)).IsElliptic
    rw [← base_short_curve]
    infer_instance
  have smooth := short_curve_cubic_discriminant_nonzero a' b'
  have root' : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a' b')).IsRoot (embed x) := by
    rw [← map_j_invariant embed a b]
    exact root_map ell terms f embed x (jInvariant a b) root
  have accepted' : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f' (jInvariant a' b')) (embed x))
      (branchWitness ell terms) := by
    rw [← map_j_invariant embed a b]
    exact (prime_field_acceptance_iff p ell terms f x (jInvariant a b)).mpr accepted
  obtain ⟨Q, order, kernel⟩ := accepted_generic_kernel_is_cyclic zeta ell terms primitive large
    f' (embed x) (jInvariant a' b') root' accepted'
  have qNZ := coordinate_scale_nonzero a' b' aNZ bNZ
  obtain ⟨u, uRoot⟩ := IsAlgClosed.exists_pow_nat_eq (coordinateScale a' b') (show 0<2 by decide)
  have uNZ : u≠0 := by
    intro zero
    exact qNZ (by simpa only [zero, zero_pow (by decide : 2≠0)] using uRoot.symm)
  let unit : (Ω p)ˣ := Units.mk0 u uNZ
  have unitRoot : (unit:Ω p)^2=coordinateScale a' b' := uRoot
  let e := canonicalPointScale a' b' smooth bNZ unit unitRoot
  rw [base_short_curve]
  refine ⟨e.symm Q, (e.symm.addOrderOf_eq Q).trans order, ?_⟩
  rw [unscale_map, specialized_kernel_map, map_coordinate_scale, map_j_invariant, kernel]
  exact canonical_kernel_unscale_back a' b' smooth aNZ bNZ unit unitRoot Q ((ell-1)/2)

theorem accepted_original_signed_trace (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f (jInvariant a b)) x)
      (branchWitness ell terms)) :
    ∃ P : ((SchoofTorsionRing.shortCurve a b)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (unscale (coordinateScale a b) ((ell-1)/2)
        (specializedKernel ell terms f x (jInvariant a b))).map (algebraMap (ZMod p) (Ω p))=
        cyclicKernel Point.xCoord P ((ell-1)/2) ∧
      ∃ scalar : ℤ, pointFrobenius p (SchoofTorsionRing.shortCurve a b) P=scalar • P ∧
        (scalar : ZMod ell)≠0 ∧
        ((SchoofTorsionRing.shortCurve a b).frobeniusTrace : ZMod ell)=
          (scalar : ZMod ell)+(p : ZMod ell)/(scalar : ZMod ell) := by
  obtain ⟨P, order, kernel⟩ := accepted_original_kernel p zeta ell terms primitive large f a b x
    aNonzero bNonzero root accepted
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  obtain ⟨scalar, eigen, nonzero, trace⟩ := rational_kernel_signed_eigenvalue p ell ((ell-1)/2) shape
    (SchoofTorsionRing.shortCurve a b) P order
    (unscale (coordinateScale a b) ((ell-1)/2) (specializedKernel ell terms f x (jInvariant a b)))
    kernel (auxiliary_characteristic_excluded p ell f)
  exact ⟨P, order, kernel, scalar, eigen, nonzero, trace⟩

theorem accepted_original_trace (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (admissible : ell+1<p) (a b x : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b)).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom
      (Polynomial.eval₂RingHom (primeSpecialization p ell admissible) (jInvariant a b)) x)
      (branchWitness ell terms)) :
    ∃ P : ((SchoofTorsionRing.shortCurve a b)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (unscale (coordinateScale a b) ((ell-1)/2)
        (specializedKernel ell terms (primeSpecialization p ell admissible) x (jInvariant a b))).map
          (algebraMap (ZMod p) (Ω p))=cyclicKernel Point.xCoord P ((ell-1)/2) ∧
      ∃ scalar : ℤ, pointFrobenius p (SchoofTorsionRing.shortCurve a b) P=scalar • P ∧
        (scalar : ZMod ell)≠0 ∧
        ((SchoofTorsionRing.shortCurve a b).frobeniusTrace : ZMod ell)=
          (scalar : ZMod ell)+(p : ZMod ell)/(scalar : ZMod ell) := by
  have primitive : IsPrimitiveRoot (SEAEtaAnalyticTwists.rootUnit ell) ell := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [SEAEtaAnalyticTwists.root_unit_val] using
      SEAEtaAnalyticConjugates.root_primitive ell (by omega)
  exact accepted_original_signed_trace p (SEAEtaAnalyticTwists.rootUnit ell) ell terms primitive
    large (primeSpecialization p ell admissible) a b x aNonzero bNonzero root accepted

end Cryptopals.SEAAcceptedOriginalKernel59
