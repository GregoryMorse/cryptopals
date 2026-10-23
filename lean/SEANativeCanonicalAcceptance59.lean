import SEAProposalAcceptance59
import SEAElkiesGuardScale59
import SEACompiledSourceCurve59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Actual original-curve generic guards imply acceptance of the
canonical compiled proposal used by eta specialization. The rational
scale is nonzero, and no canonical-success premise is supplied. -/
namespace Cryptopals.SEANativeCanonicalAcceptance59

open Polynomial SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEACanonicalCurveTransport59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAElkiesProposalProgram59 SEAElkiesProposalGuards59 SEAElkiesGuardScale59 SEAProposalAcceptance59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem native_guards_scale {A F : Type*} [CommRing A] [Field F]
    (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A) (ell s : ℕ)
    (q a b g : F) (qNZ : q≠0) (threeNZ : (3:F)≠0) (ellNZ : (ell:F)≠0)
    (accepted : Guards (stages (fieldArithmetic coefficients P) ell s a b g) g) :
    Guards (stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g) g := by
  apply native_guards_unscale coefficients P ell s q⁻¹ (q^2*a) (q^3*b) g
    (inv_ne_zero qNZ) threeNZ ellNZ
  have back (n : ℕ) (value : F) : q⁻¹^n*(q^n*value)=value := by
    rw [← mul_assoc, ← mul_pow, inv_mul_cancel₀ qNZ, one_pow, one_mul]
  simpa only [back] using accepted

theorem original_guards_imply_canonical_acceptance {F : Type*} [Field F]
    (ell terms : ℕ) (large : 2<ell) (f : Coefficients ell →+* F) (a b g : F)
    (smooth : cubicDiscriminant a b≠0) (aNonzero : a≠0) (bNonzero : b≠0)
    (accepted : Guards (stages (fieldArithmetic f (SEACompiledCanonicalKernel59.relation ell terms))
      ell (SEAEtaParameters.sourceS ell) a b g) g) :
    Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f (jInvariant a b)) g)
      (branchWitness ell terms) := by
  have : NeZero (2:F) := ⟨mapped_small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  have : NeZero (3:F) := ⟨mapped_small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  have ellNZ : (ell:F)≠0 := mapped_small_integer_nonzero ell f ell (by omega) (by omega)
  let h : SourceRing ell →+* F := Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f (jInvariant a b)) g
  obtain ⟨scalarMap, etaValue, jValue, aValue, bValue⟩ := specialized_argument_values ell f g (jInvariant a b)
  have generic : jInvariant a b-1728≠0 := sub_ne_zero.mpr (generic_j_ne_constant a b smooth bNonzero)
  have jGood : Good h (jArgument ell) := good_atom h _
  have etaGood : Good h (etaArgument ell) := good_atom h _
  have denominatorNZ : value h (jArgument ell-1728)≠0 := by
    have constant : value h (1728 : Expr (SourceRing ell))=(1728:F) := by simp [value, h]
    rw [value_sub, jValue, constant]
    exact generic
  have sourceAGood : Good h (sourceAExpression ell) := by
    change Good h (-3*jArgument ell/(jArgument ell-1728))
    apply (good_divide h _ _).mpr
    refine ⟨?_, ?_, denominatorNZ⟩
    · exact (good_times h _ _).mpr ⟨(good_negative h _).mpr (good_atom h _), jGood⟩
    · exact (good_minus h _ _).mpr ⟨jGood, good_atom h _⟩
  have sourceBGood : Good h (sourceBExpression ell) := by
    change Good h (-2*jArgument ell/(jArgument ell-1728))
    apply (good_divide h _ _).mpr
    refine ⟨?_, ?_, denominatorNZ⟩
    · exact (good_times h _ _).mpr ⟨(good_negative h _).mpr (good_atom h _), jGood⟩
    · exact (good_minus h _ _).mpr ⟨jGood, good_atom h _⟩
  have canonicalGuards := native_guards_scale f (SEACompiledCanonicalKernel59.relation ell terms)
    ell (SEAEtaParameters.sourceS ell) (coordinateScale a b) a b g
    (coordinate_scale_nonzero a b aNonzero bNonzero) (NeZero.ne (3:F)) ellNZ accepted
  rw [← canonical_a_is_scaled a b smooth bNonzero,
    ← canonical_b_is_scaled a b smooth bNonzero] at canonicalGuards
  apply native_guards_imply_compiled_b (liftCoefficients ell) h
    (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
    (sourceAExpression ell) (sourceBExpression ell) (etaArgument ell) sourceAGood sourceBGood etaGood
  rw [scalarMap, etaValue, aValue, bValue]
  exact canonicalGuards

end Cryptopals.SEANativeCanonicalAcceptance59
