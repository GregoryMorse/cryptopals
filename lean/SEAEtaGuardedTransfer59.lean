import SEAEtaLocalizedNorm59
import SEAEtaRationalExpression59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Transfer rational source identities through the actual localized
norm while retaining every intermediate inverse guard. The supplied
identities concern actual complex eta conjugates, not finite-field
kernels or a desired trace. -/
namespace Cryptopals.SEAEtaGuardedTransfer59

open Polynomial SEAEtaLocalizedNorm59 SEAEtaRationalExpression59

-- Pin the inner polynomial's semiring view to its commutative-ring
-- instance, avoiding the nested localization/polynomial instance diamond.
noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

noncomputable def complexEvaluation (ell : ℕ) (z : UpperHalfPlane) (x : ℂ) :
    Polynomial (Polynomial (Coefficients ell)) →+* ℂ :=
  Polynomial.eval₂RingHom (SEAEtaAlgebraicTransfer59.evaluation (complexEmbedding ell) z) x

theorem cleared_identity_divisible (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (left right : Expression (Polynomial (Polynomial (Coefficients ell))))
    (analytic : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ index : Option (Fin ell),
        let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
        Good f left ∧ Good f right ∧ value f left = value f right) :
    localizedNorm ell terms ∣ clearedDifference (R := Polynomial (Polynomial (Coefficients ell))) left right := by
  apply localized_norm_dvd_of_analytic_identities zeta ell terms prime primitive
  filter_upwards [analytic] with z hz
  intro index
  have h := (values_eq_iff_cleared _ left right (hz index).1 (hz index).2.1).mp (hz index).2.2
  exact h

theorem specialized_rational_identity {F : Type*} [Field F]
    (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (left right : Expression (Polynomial (Polynomial (Coefficients ell))))
    (analytic : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      ∀ index : Option (Fin ell),
        let f := complexEvaluation ell z (SEAEtaAnalyticNorm.conjugate ell z index)
        Good f left ∧ Good f right ∧ value f left = value f right)
    (f : Coefficients ell →+* F) (x y : F)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (leftGood : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) left)
    (rightGood : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) right) :
    value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) left =
      value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) right := by
  apply values_eq_of_cleared _ left right leftGood rightGood
  apply SEAEtaAlgebraicTransfer59.identity_at_specialized_root (localizedNorm ell terms)
    (clearedDifference (R := Polynomial (Polynomial (Coefficients ell))) left right)
    (cleared_identity_divisible zeta ell terms prime primitive left right analytic)
    (Polynomial.eval₂RingHom f y) x
  rw [← Polynomial.eval_map, localizedNorm,
    norm_specialization ell terms (inverse ell) f y (mapped_inverse_constraint ell f)]
  exact root

end Cryptopals.SEAEtaGuardedTransfer59
