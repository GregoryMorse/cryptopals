import SEACompiledDivisionTransfer59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The accepted specialized source really is a smooth canonical curve.
The coefficient map already supplies every small integer unit; source
nonzero guards exclude j=0 and j=1728. No smoothness premise is added. -/
namespace Cryptopals.SEACompiledSourceCurve59

open Polynomial QuadraticTwistCount SEAEtaLocalizedNorm59
open SEACompiledCanonicalKernel59 SEACompiledDivisionTransfer59 SEACanonicalLiteralKernel59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesProposalProgram59
open SEAElkiesProposalGuards59 SEAEtaCanonicalModel59 SEACanonicalCurveTransport59

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

variable {F : Type*} [Field F]

theorem mapped_small_integer_nonzero (ell : ℕ) (f : Coefficients ell →+* F)
    (n : ℕ) (positive : 0<n) (within : n≤ell+1) : (n:F)≠0 := by
  have unit := mapped_inverse_constraint ell f
  obtain ⟨m, product⟩ := Nat.dvd_factorial positive within
  have castProduct : ((ell+1).factorial:F)=(n:F)*(m:F) := by
    simpa only [Nat.cast_mul] using congrArg (fun k : ℕ => (k:F)) product
  intro zero
  rw [castProduct, zero, zero_mul, zero_mul] at unit
  exact zero_ne_one unit

theorem specialized_argument_values (ell : ℕ) (f : Coefficients ell →+* F) (x y : F) :
    let h : SourceRing ell →+* F := Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x
    h.comp (liftCoefficients ell)=f ∧ value h (etaArgument ell)=x ∧
      value h (jArgument ell)=y ∧ value h (sourceAExpression ell)=canonicalA y ∧
      value h (sourceBExpression ell)=canonicalB y := by
  let h : SourceRing ell →+* F := Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x
  have scalarMap : h.comp (liftCoefficients ell)=f := by ext r; simp [h, liftCoefficients]
  have etaValue : value h (etaArgument ell)=x := by simp [etaArgument, value, h]
  have jValue : value h (jArgument ell)=y := by simp [jArgument, value, h]
  refine ⟨scalarMap, etaValue, jValue, ?_, ?_⟩
  · simp [sourceAExpression, canonicalA, jArgument, value]
  · simp [sourceBExpression, canonicalB, jArgument, value]

noncomputable def specializedKernel (ell terms : ℕ) (f : Coefficients ell →+* F) (x y : F) : Polynomial F :=
  nativeKernel f (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
    (canonicalA y) (canonicalB y) x

theorem accepted_canonical_parameters (ell terms : ℕ) (f : Coefficients ell →+* F) (x y : F)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (recoveryWitness ell terms)) : y≠0 ∧ y-1728≠0 := by
  let h : SourceRing ell →+* F := Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x
  have branch := ((recovery_witness_good_iff ell terms h).mp accepted).1
  have guards := compiled_b_implies_native_guards (liftCoefficients ell) h
    (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
    (sourceAExpression ell) (sourceBExpression ell) (etaArgument ell) branch
  obtain ⟨scalarMap, etaValue, _, aValue, bValue⟩ := specialized_argument_values ell f x y
  rw [scalarMap, etaValue, aValue, bValue] at guards
  have nativeFour := guards.four
  change -canonicalA y/3≠0 at nativeFour
  constructor
  · intro zero
    apply nativeFour
    rw [zero]
    simp [canonicalA]
  · intro zero
    have same := sub_eq_zero.mp zero
    apply nativeFour
    rw [same]
    simp [canonicalA]

theorem accepted_canonical_is_elliptic (ell terms : ℕ) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (recoveryWitness ell terms)) : (shortCurve (canonicalA y) (canonicalB y)).IsElliptic := by
  have : NeZero (2:F) := ⟨mapped_small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  have : NeZero (3:F) := ⟨mapped_small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  obtain ⟨yNZ, ordinary⟩ := accepted_canonical_parameters ell terms f x y accepted
  have smooth := canonical_model_smooth y yNZ ordinary
  have sixteen : (16:F)≠0 := by
    convert pow_ne_zero 4 (NeZero.ne (2:F)) using 1
    norm_num
  rw [WeierstrassCurve.isElliptic_iff, isUnit_iff_ne_zero, short_curve_discriminant]
  exact mul_ne_zero (neg_ne_zero.mpr sixteen) smooth

theorem specialized_kernel_divides_canonical (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (recoveryWitness ell terms)) : specializedKernel ell terms f x y ∣
      (SchoofTorsionRing.shortCurve (canonicalA y) (canonicalB y)).preΨ (ell:Int) := by
  have divides := specialized_native_kernel_divides zeta ell terms primitive large f x y root accepted
  obtain ⟨scalarMap, etaValue, _, aValue, bValue⟩ := specialized_argument_values ell f x y
  dsimp only at divides
  rw [scalarMap, etaValue, aValue, bValue] at divides
  exact divides

end Cryptopals.SEACompiledSourceCurve59
