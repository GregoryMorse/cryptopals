import SEAComputedSubgroupFrobenius59
import SEAElkiesDescendedSource59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! A prime-field root accepted by the actual generic eta program supplies
the rational cyclic kernel, the signed Frobenius eigenvalue and a genuine
separable quotient over the base field. Neither the subgroup nor a rational
generator is an input premise. -/
namespace Cryptopals.SEAAcceptedRationalKernel59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine TauCeti
open SEAEtaLocalizedNorm59 SEAEtaRationalExpression59 SEAEtaExpressionNaturality59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEACompiledRecoveryAcceptance59 SEACompiledKernelNaturality59
open SEAComputedSubgroupFrobenius59 SEACyclicKernelFrobenius59 SEAElkiesCyclicKernel

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

variable (p : ℕ) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

omit [DecidableEq (Ω p)] in
theorem prime_field_acceptance_iff (ell terms : ℕ) (f : Coefficients ell →+* ZMod p)
    (x j : ZMod p) :
    Good (Polynomial.eval₂RingHom
      (Polynomial.eval₂RingHom ((algebraMap (ZMod p) (Ω p)).comp f)
        (algebraMap (ZMod p) (Ω p) j)) (algebraMap (ZMod p) (Ω p) x))
      (branchWitness ell terms) ↔
      Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) x)
        (branchWitness ell terms) := by
  rw [← nested_evaluation_comp]
  exact good_comp_iff _ (algebraMap (ZMod p) (Ω p)) _

omit [DecidableEq (Ω p)] in
theorem accepted_prime_field_is_elliptic (ell terms : ℕ) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (x j : ZMod p)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) x)
      (branchWitness ell terms)) : (canonicalCurve p j).IsElliptic := by
  exact accepted_canonical_is_elliptic ell terms large f x j
    ((recovery_iff_branch ell terms large f x j).mpr accepted)

omit [DecidableEq (Ω p)] in
theorem auxiliary_characteristic_excluded (ell : ℕ) [Fact (Nat.Prime ell)]
    (f : Coefficients ell →+* ZMod p) : (p : ZMod ell)≠0 := by
  have ellNZ : (ell : ZMod p)≠0 := mapped_small_integer_nonzero ell f ell
    (Fact.out : Nat.Prime ell).pos (by omega)
  have different : p≠ell := by
    intro same
    subst p
    exact ellNZ (by simp)
  intro zero
  have divides : ell∣p := (ZMod.natCast_eq_zero_iff p ell).mp zero
  rcases (Fact.out : Nat.Prime p).eq_one_or_self_of_dvd ell divides with one | same
  · exact (Fact.out : Nat.Prime ell).ne_one one
  · exact different same.symm

theorem accepted_prime_field_kernel (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (x j : ZMod p)
    (root : (SEAEtaUniversalNewton59.fiber ell terms j).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) x)
      (branchWitness ell terms)) :
    ∃ P : ((canonicalCurve p j)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (specializedKernel ell terms f x j).map (algebraMap (ZMod p) (Ω p))=
        cyclicKernel Point.xCoord P ((ell-1)/2) := by
  rw [specialized_kernel_map]
  exact accepted_base_kernel p zeta ell terms primitive large _ _ j
    (root_map ell terms f (algebraMap (ZMod p) (Ω p)) x j root)
    ((prime_field_acceptance_iff p ell terms f x j).mpr accepted)

theorem rational_kernel_signed_eigenvalue (ell d : ℕ) [Fact (Nat.Prime ell)]
    (shape : ell=2*d+1) (W : WeierstrassCurve (ZMod p)) [W.IsElliptic]
    (P : (W⁄(Ω p)).toAffine.Point) (order : addOrderOf P=ell)
    (base : (ZMod p)[X])
    (kernel : base.map (algebraMap (ZMod p) (Ω p))=cyclicKernel Point.xCoord P d)
    (distinct : (p : ZMod ell)≠0) :
    ∃ scalar : ℤ, pointFrobenius p W P=scalar • P ∧ (scalar : ZMod ell)≠0 ∧
      (W.frobeniusTrace : ZMod ell)=(scalar : ZMod ell)+(p : ZMod ell)/(scalar : ZMod ell) := by
  subst ell
  exact SEAElkiesDescendedSource59.rational_kernel_has_signed_eigenvalue p d W P order base kernel distinct

theorem accepted_prime_field_signed_eigenvalue (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (x j : ZMod p)
    (root : (SEAEtaUniversalNewton59.fiber ell terms j).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) x)
      (branchWitness ell terms)) :
    ∃ P : ((canonicalCurve p j)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (specializedKernel ell terms f x j).map (algebraMap (ZMod p) (Ω p))=
        cyclicKernel Point.xCoord P ((ell-1)/2) ∧
      ∃ scalar : ℤ, pointFrobenius p (canonicalCurve p j) P=scalar • P ∧
        (scalar : ZMod ell)≠0 ∧
        ((canonicalCurve p j).frobeniusTrace : ZMod ell)=
          (scalar : ZMod ell)+(p : ZMod ell)/(scalar : ZMod ell) := by
  have := accepted_prime_field_is_elliptic p ell terms large f x j accepted
  obtain ⟨P, order, kernel⟩ := accepted_prime_field_kernel p zeta ell terms primitive large f x j root accepted
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  obtain ⟨scalar, eigen, nonzero, trace⟩ :=
    rational_kernel_signed_eigenvalue p ell ((ell-1)/2) shape
      (canonicalCurve p j) P order (specializedKernel ell terms f x j) kernel
      (auxiliary_characteristic_excluded p ell f)
  exact ⟨P, order, kernel, scalar, eigen, nonzero, trace⟩

theorem accepted_prime_field_quotient (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* ZMod p) (x j : ZMod p)
    (root : (SEAEtaUniversalNewton59.fiber ell terms j).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) x)
      (branchWitness ell terms)) :
    letI := accepted_prime_field_is_elliptic p ell terms large f x j accepted
    ∃ P : ((canonicalCurve p j)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      (specializedKernel ell terms f x j).map (algebraMap (ZMod p) (Ω p))=
        cyclicKernel Point.xCoord P ((ell-1)/2) ∧
      ∃ V : WeierstrassCurve (ZMod p), V.IsElliptic ∧
        ∃ phi : Isogeny (canonicalCurve p j).toAffine V.toAffine,
          phi.degree=ell ∧
          Algebra.IsSeparable phi.fieldPullback.fieldRange (canonicalCurve p j).toAffine.FunctionField ∧
          (phi.map (algebraMap (ZMod p) (Ω p))).ker=AddSubgroup.zmultiples
            (Point.equivBaseChangeSelf ((canonicalCurve p j)⁄(Ω p)).toAffine P) := by
  have := accepted_prime_field_is_elliptic p ell terms large f x j accepted
  obtain ⟨P, order, kernel⟩ := accepted_prime_field_kernel p zeta ell terms primitive large f x j root accepted
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  obtain ⟨V, smooth, phi, degree, separable, actualKernel⟩ :=
    SEACyclicQuotientDescent59.rational_kernel_supplies_base_isogeny (canonicalCurve p j)
      P ((ell-1)/2) (order.trans shape) (specializedKernel ell terms f x j) kernel
  exact ⟨P, order, kernel, V, smooth, phi, degree.trans shape.symm, separable, actualKernel⟩

end Cryptopals.SEAAcceptedRationalKernel59
