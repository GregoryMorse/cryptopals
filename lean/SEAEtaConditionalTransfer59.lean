import SEAEtaGuardedTransfer59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Transfer identities that hold whenever the actual source's guards
accept. Multiplying the cleared identity by the complete guard product
makes it valid at rejected analytic inputs too. At a specialized accepted
root the guard product is nonzero and can be cancelled. No eventual
acceptance of all analytic conjugates is needed. -/
namespace Cryptopals.SEAEtaConditionalTransfer59

open Polynomial SEAEtaRationalExpression59 SEAEtaGuardedTransfer59
open SEAEtaLocalizedNorm59

variable {R F : Type*} [CommRing R] [Field F]

def guardProduct (e : Expression R) : R := (guards e).prod

theorem guard_product_nonzero_iff (f : R →+* F) (e : Expression R) :
    f (guardProduct e) ≠ 0 ↔ Good f e := by
  unfold guardProduct Good
  generalize guards e = items
  induction items with
  | nil => simp
  | cons a items ih => simp [List.prod_cons, map_mul, ih]

def guardedDifference (left right : Expression R) : R :=
  guardProduct left * guardProduct right * clearedDifference left right

theorem conditional_identity_guarded_zero (f : R →+* F) (left right : Expression R)
    (identity : Good f left → Good f right → value f left = value f right) :
    f (guardedDifference left right) = 0 := by
  classical
  by_cases leftGood : Good f left
  · by_cases rightGood : Good f right
    · have zero := (values_eq_iff_cleared f left right leftGood rightGood).mp
        (identity leftGood rightGood)
      simp only [guardedDifference, map_mul, zero, mul_zero]
    · have zero : f (guardProduct right) = 0 := by
        by_contra nonzero
        exact rightGood ((guard_product_nonzero_iff f right).mp nonzero)
      simp only [guardedDifference, map_mul, zero, mul_zero, zero_mul]
  · have zero : f (guardProduct left) = 0 := by
      by_contra nonzero
      exact leftGood ((guard_product_nonzero_iff f left).mp nonzero)
    simp only [guardedDifference, map_mul, zero, zero_mul]

theorem identity_of_guarded_zero (f : R →+* F) (left right : Expression R)
    (leftGood : Good f left) (rightGood : Good f right)
    (identity : f (guardedDifference left right) = 0) :
    value f left = value f right := by
  apply values_eq_of_cleared f left right leftGood rightGood
  have leftNonzero := (guard_product_nonzero_iff f left).mpr leftGood
  have rightNonzero := (guard_product_nonzero_iff f right).mpr rightGood
  simp only [guardedDifference, map_mul] at identity
  exact (mul_eq_zero.mp identity).resolve_left (mul_ne_zero leftNonzero rightNonzero)

def guardedDifferenceWith (witness left right : Expression R) : R :=
  guardProduct witness * guardedDifference left right

/-- `witness` retains the full source branch's inverse guards, including
computations whose value is unused by a low-degree output cell. -/
theorem conditional_identity_guarded_zero_with (f : R →+* F)
    (witness left right : Expression R)
    (identity : Good f witness → Good f left → Good f right → value f left = value f right) :
    f (guardedDifferenceWith witness left right) = 0 := by
  classical
  by_cases good : Good f witness
  · have zero := conditional_identity_guarded_zero f left right (identity good)
    simp only [guardedDifferenceWith, map_mul, zero, mul_zero]
  · have zero : f (guardProduct witness) = 0 := by
      by_contra nonzero
      exact good ((guard_product_nonzero_iff f witness).mp nonzero)
    simp only [guardedDifferenceWith, map_mul, zero, zero_mul]

theorem identity_of_guarded_zero_with (f : R →+* F) (witness left right : Expression R)
    (witnessGood : Good f witness) (leftGood : Good f left) (rightGood : Good f right)
    (identity : f (guardedDifferenceWith witness left right) = 0) :
    value f left = value f right := by
  apply identity_of_guarded_zero f left right leftGood rightGood
  simp only [guardedDifferenceWith, map_mul] at identity
  exact (mul_eq_zero.mp identity).resolve_left
    ((guard_product_nonzero_iff f witness).mpr witnessGood)

-- Match the inner polynomial's commutative-ring semiring projection,
-- as in the original localized-norm transfer.
noncomputable local instance polynomialSemiring (ell : Nat) :
    Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem conditional_cleared_identity_divisible (zeta : ℂˣ) (ell terms : Nat) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (left right : Expression (Polynomial (Polynomial (Coefficients ell))))
    (analytic : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ index : Option (Fin ell),
        let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
        Good f left → Good f right → value f left = value f right) :
    localizedNorm ell terms ∣
      guardedDifference (R := Polynomial (Polynomial (Coefficients ell))) left right := by
  apply localized_norm_dvd_of_analytic_identities zeta ell terms prime primitive
  filter_upwards [analytic] with z hz
  intro index
  exact conditional_identity_guarded_zero _ left right (hz index)

theorem conditional_specialized_rational_identity {K : Type*} [Field K]
    (zeta : ℂˣ) (ell terms : Nat) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (left right : Expression (Polynomial (Polynomial (Coefficients ell))))
    (analytic : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ index : Option (Fin ell),
        let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
        Good f left → Good f right → value f left = value f right)
    (f : Coefficients ell →+* K) (x y : K)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (leftGood : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) left)
    (rightGood : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) right) :
    value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) left =
      value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) right := by
  apply identity_of_guarded_zero _ left right leftGood rightGood
  apply analytic_identity_at_specialized_root zeta ell terms prime primitive
    (guardedDifference (R := Polynomial (Polynomial (Coefficients ell))) left right)
    _ f x y root
  filter_upwards [analytic] with z hz
  intro index
  exact conditional_identity_guarded_zero _ left right (hz index)

theorem conditional_specialized_rational_identity_with {K : Type*} [Field K]
    (zeta : ℂˣ) (ell terms : Nat) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (witness left right : Expression (Polynomial (Polynomial (Coefficients ell))))
    (analytic : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ index : Option (Fin ell),
        let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
        Good f witness → Good f left → Good f right → value f left = value f right)
    (f : Coefficients ell →+* K) (x y : K)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (witnessGood : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) witness)
    (leftGood : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) left)
    (rightGood : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) right) :
    value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) left =
      value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) right := by
  apply identity_of_guarded_zero_with _ witness left right witnessGood leftGood rightGood
  apply analytic_identity_at_specialized_root zeta ell terms prime primitive
    (guardedDifferenceWith (R := Polynomial (Polynomial (Coefficients ell))) witness left right)
    _ f x y root
  filter_upwards [analytic] with z hz
  intro index
  exact conditional_identity_guarded_zero_with _ witness left right (hz index)

end Cryptopals.SEAEtaConditionalTransfer59
