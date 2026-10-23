import SEAEtaAlgebraicTransfer59
import Mathlib.RingTheory.Localization.Away.Basic

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The source eta norm over Z[1/(ell+1)!]. Both its complex realization
and its admissible prime-field realization arise from honest ring maps.
This makes the analytic polynomial-identity transfer theorem applicable
without mapping the rationals into positive characteristic. -/
namespace Cryptopals.SEAEtaLocalizedNorm59

open Polynomial SEAEtaUniversalNewton59 SEAEtaPolynomialSeries

theorem evaluation_map {R S : Type*} [CommRing R] [CommRing S]
    (f : R →+* S) (x y t : R) (p : MvPolynomial (Fin 3) ℤ) :
    f (SEAEtaUniversalNewton59.evaluation x y t p) =
      SEAEtaUniversalNewton59.evaluation (f x) (f y) (f t) p := by
  unfold SEAEtaUniversalNewton59.evaluation
  rw [MvPolynomial.map_eval₂Hom]
  have base : f.comp (Int.castRingHom R) = Int.castRingHom S := by ext n; simp
  rw [base]
  have coordinateMap : (fun i : Fin 3 => f (if i = 0 then x else if i = 1 then y else t)) =
      (fun i => if i = 0 then f x else if i = 1 then f y else f t) := by
    funext i
    split_ifs <;> rfl
  rw [coordinateMap]

noncomputable def normPolynomial {R : Type*} [CommRing R] (ell terms : ℕ) (t : R) :
    Polynomial (Polynomial R) :=
  ∑ g ∈ Finset.range (ell+2), Polynomial.monomial g
    (SEAEtaUniversalNewton59.evaluation (0 : R[X]) Polynomial.X (Polynomial.C t)
      (SEAEtaUniversalNewton59.recover (ell+1)
        (SEAEtaUniversalNewton59.tracePolynomial ell terms) (ell+1-g)))

theorem norm_polynomial_degree_le {R : Type*} [CommRing R] (ell terms : ℕ) (t : R) :
    (normPolynomial ell terms t).natDegree ≤ ell+1 := by
  apply Polynomial.natDegree_sum_le_of_forall_le
  intro g member
  exact (Polynomial.natDegree_monomial_le _).trans (by have := Finset.mem_range.mp member; omega)

theorem norm_polynomial_top_coefficient {R : Type*} [CommRing R] (ell terms : ℕ) (t : R) :
    (normPolynomial ell terms t).coeff (ell+1) = 1 := by
  classical
  simp [normPolynomial, Polynomial.finsetSum_coeff, Polynomial.coeff_monomial,
    SEAEtaUniversalNewton59.recover]

theorem norm_polynomial_monic {R : Type*} [CommRing R] (ell terms : ℕ) (t : R) :
    (normPolynomial ell terms t).Monic :=
  Polynomial.monic_of_natDegree_le_of_coeff_eq_one (ell+1)
    (norm_polynomial_degree_le ell terms t) (norm_polynomial_top_coefficient ell terms t)

theorem norm_polynomial_degree {R : Type*} [CommRing R] [Nontrivial R]
    (ell terms : ℕ) (t : R) : (normPolynomial ell terms t).natDegree = ell+1 :=
  Polynomial.natDegree_eq_of_le_of_coeff_ne_zero (norm_polynomial_degree_le ell terms t)
    (by rw [norm_polynomial_top_coefficient]; exact one_ne_zero)

theorem norm_specialization {R F : Type*} [CommRing R] [Field F]
    (ell terms : ℕ) (t : R) (f : R →+* F) (y : F)
    (unit : ((ell+1).factorial : F) * f t = 1) :
    (normPolynomial ell terms t).map (Polynomial.eval₂RingHom f y) =
      SEAEtaUniversalNewton59.fiber ell terms y := by
  unfold normPolynomial SEAEtaUniversalNewton59.fiber SEAEtaNewton.assemble
  rw [Polynomial.map_sum]
  apply Finset.sum_congr rfl
  intro g member
  rw [Polynomial.map_monomial]
  congr 1
  rw [evaluation_map]
  simp only [map_zero, Polynomial.coe_eval₂RingHom, Polynomial.eval₂_X, Polynomial.eval₂_C]
  simpa only [SEAEtaUniversalNewton59.trace_polynomial_value] using
    SEAEtaUniversalNewton59.recover_evaluation (ell+1)
      (SEAEtaUniversalNewton59.tracePolynomial ell terms) 0 y (f t) unit (ell+1-g) (by omega)

def denominator (ell : ℕ) : ℤ := (ell+1).factorial

abbrev Coefficients (ell : ℕ) := Localization.Away (denominator ell)

noncomputable def inverse (ell : ℕ) : Coefficients ell :=
  IsLocalization.Away.invSelf (denominator ell)

theorem inverse_constraint (ell : ℕ) :
    ((ell+1).factorial : Coefficients ell) * inverse ell = 1 := by
  simpa only [inverse, denominator, map_natCast] using
    IsLocalization.Away.mul_invSelf (S := Coefficients ell) (denominator ell)

theorem mapped_inverse_constraint {F : Type*} [CommRing F] (ell : ℕ)
    (f : Coefficients ell →+* F) : ((ell+1).factorial : F) * f (inverse ell) = 1 := by
  have h := congrArg f (inverse_constraint ell)
  simpa only [map_mul, map_natCast, map_one] using h

noncomputable def complexEmbedding (ell : ℕ) : Coefficients ell →+* ℂ :=
  Localization.awayLift (Int.castRingHom ℂ) (denominator ell)
    (isUnit_iff_ne_zero.mpr (by
      change (((ell+1).factorial : ℤ) : ℂ) ≠ 0
      exact_mod_cast Nat.factorial_ne_zero (ell+1)))

instance coefficients_nontrivial (ell : ℕ) : Nontrivial (Coefficients ell) :=
  (complexEmbedding ell).domain_nontrivial

theorem complex_embedding_int (ell : ℕ) (a : ℤ) :
    complexEmbedding ell (algebraMap ℤ (Coefficients ell) a) = (a : ℂ) := by
  simp [complexEmbedding, Localization.awayLift]

theorem complex_embedding_injective (ell : ℕ) : Function.Injective (complexEmbedding ell) := by
  apply (IsLocalization.injective_iff_map_algebraMap_eq
    (Submonoid.powers (denominator ell)) (complexEmbedding ell)).mpr
  intro x y
  constructor
  · intro equal
    exact congrArg (complexEmbedding ell) equal
  · intro equal
    rw [complex_embedding_int, complex_embedding_int] at equal
    have same : x = y := Int.cast_injective equal
    rw [same]

noncomputable def primeSpecialization (p ell : ℕ) [Fact (Nat.Prime p)] (large : ell+1 < p) :
    Coefficients ell →+* ZMod p :=
  Localization.awayLift (Int.castRingHom (ZMod p)) (denominator ell)
    (isUnit_iff_exists_inv.mpr ⟨((ell+1).factorial : ZMod p)⁻¹,
      by simpa only [denominator, map_natCast] using
        SEAEtaUniversalNewton59.prime_field_denominator p ell large⟩)

noncomputable def localizedNorm (ell terms : ℕ) : Polynomial (Polynomial (Coefficients ell)) :=
  normPolynomial ell terms (inverse ell)

theorem complex_localized_norm (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell) (z : UpperHalfPlane) :
    (localizedNorm ell terms).map
        (SEAEtaAlgebraicTransfer59.evaluation (complexEmbedding ell) z) =
      ∏ index : Option (Fin ell),
        (Polynomial.X - Polynomial.C (SEAEtaAnalyticNorm.conjugate ell z index)) := by
  unfold SEAEtaAlgebraicTransfer59.evaluation
  rw [localizedNorm, norm_specialization ell terms (inverse ell) (complexEmbedding ell)
    (SEAEtaJAnalytic.analyticJQuotient z) (mapped_inverse_constraint ell _)]
  exact SEAEtaUniversalNewton59.complex_fiber_is_actual_norm zeta ell terms prime primitive z

theorem prime_localized_norm (p ell terms : ℕ) [Fact (Nat.Prime p)]
    (large : ell+1 < p) (y : ZMod p) :
    (localizedNorm ell terms).map (Polynomial.eval₂RingHom (primeSpecialization p ell large) y) =
      SEAEtaUniversalNewton59.fiber ell terms y :=
  norm_specialization ell terms (inverse ell) _ y (mapped_inverse_constraint ell _)

/-- Every polynomial identity on the actual complex eta quotients gives
a divisibility certificate over Z[1/(ell+1)!], ready for modular reduction. -/
theorem localized_norm_dvd_of_analytic_identities (zeta : ℂˣ)
    (ell terms : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell)
    (p : Polynomial (Polynomial (Coefficients ell)))
    (identities : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ index : Option (Fin ell), p.eval₂
        (SEAEtaAlgebraicTransfer59.evaluation (complexEmbedding ell) z)
        (SEAEtaAnalyticNorm.conjugate ell z index) = 0) : localizedNorm ell terms ∣ p := by
  exact SEAEtaAlgebraicTransfer59.norm_dvd_of_analytic_identities
    (complexEmbedding ell) (complex_embedding_injective ell) ell prime _ p
    (norm_polynomial_monic ell terms _) (norm_polynomial_degree ell terms _)
    (complex_localized_norm zeta ell terms prime primitive) identities

/-- A proved identity on actual analytic eta conjugates holds at every
root of the source norm after any field specialization of the localization.
The positive-characteristic geometric meaning of that root is not a premise. -/
theorem analytic_identity_at_specialized_root {F : Type*} [Field F]
    (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell)
    (p : Polynomial (Polynomial (Coefficients ell)))
    (identities : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ index : Option (Fin ell), p.eval₂
        (SEAEtaAlgebraicTransfer59.evaluation (complexEmbedding ell) z)
        (SEAEtaAnalyticNorm.conjugate ell z index) = 0)
    (f : Coefficients ell →+* F) (x y : F)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x) :
    p.eval₂ (Polynomial.eval₂RingHom f y) x = 0 := by
  apply SEAEtaAlgebraicTransfer59.identity_at_specialized_root (localizedNorm ell terms) p
    (localized_norm_dvd_of_analytic_identities zeta ell terms prime primitive p identities)
    (Polynomial.eval₂RingHom f y) x
  rw [← Polynomial.eval_map, localizedNorm,
    norm_specialization ell terms (inverse ell) f y (mapped_inverse_constraint ell f)]
  exact root

theorem analytic_identity_at_prime_extension_root
    (p ell terms : ℕ) [Fact (Nat.Prime p)] [NeZero ell]
    (large : ell+1 < p) (zeta : ℂˣ) (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell)
    (equation : Polynomial (Polynomial (Coefficients ell)))
    (identities : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ index : Option (Fin ell), equation.eval₂
        (SEAEtaAlgebraicTransfer59.evaluation (complexEmbedding ell) z)
        (SEAEtaAnalyticNorm.conjugate ell z index) = 0)
    {K : Type*} [Field K] [Algebra (ZMod p) K] (x y : K)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x) :
    equation.eval₂ (Polynomial.eval₂RingHom
      ((algebraMap (ZMod p) K).comp (primeSpecialization p ell large)) y) x = 0 :=
  analytic_identity_at_specialized_root zeta ell terms prime primitive equation identities
    _ x y root

end Cryptopals.SEAEtaLocalizedNorm59
