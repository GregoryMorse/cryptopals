import SEAEtaLocalizedNorm59
import SEAElkiesRationalKernel59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Field embeddings preserve compiled rational values, inverse guards
and the specialized eta fiber. This supplies the coefficient-level
Frobenius law without assuming a geometric eta parametrization. -/
namespace Cryptopals.SEAEtaExpressionNaturality59

open Polynomial SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaLocalizedNorm59

variable {R F E : Type*} [CommRing R] [Field F] [Field E]

theorem map_expression_value (f : R →+* F) (sigma : F →+* E) (e : Expr R) :
    sigma (value f e)=value (sigma.comp f) e := by
  induction e with
  | atom a => rfl
  | add a b ha hb => simp only [value, map_add, ha, hb]
  | mul a b ha hb => simp only [value, map_mul, ha, hb]
  | neg a ha => simp only [value, map_neg, ha]
  | inv a ha => simp only [value, map_inv₀, ha]

theorem good_comp_iff (f : R →+* F) (sigma : F →+* E) (e : Expr R) :
    Good (sigma.comp f) e ↔ Good f e := by
  constructor
  · intro good a member zero
    apply good a member
    change sigma (f a)=0
    rw [zero, map_zero]
  · intro good a member zero
    apply good a member
    apply sigma.injective
    simpa only [RingHom.comp_apply, map_zero] using zero

theorem nested_evaluation_comp (sigma : F →+* E) (f : R →+* F) (x y : F) :
    sigma.comp (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) =
      Polynomial.eval₂RingHom (Polynomial.eval₂RingHom (sigma.comp f) (sigma y)) (sigma x) := by
  ext r : 3 <;> simp [RingHom.comp_apply]

theorem coefficient_maps_unique (ell : ℕ) (f g : Coefficients ell →+* F) : f=g := by
  apply IsLocalization.ringHom_ext (Submonoid.powers (denominator ell))
  ext n
  simp

theorem fiber_map (ell terms : ℕ) (f : Coefficients ell →+* F) (sigma : F →+* E) (y : F) :
    (SEAEtaUniversalNewton59.fiber ell terms y).map sigma=
      SEAEtaUniversalNewton59.fiber ell terms (sigma y) := by
  have source := norm_specialization ell terms (inverse ell) f y (mapped_inverse_constraint ell f)
  have target := norm_specialization ell terms (inverse ell) (sigma.comp f) (sigma y)
    (mapped_inverse_constraint ell (sigma.comp f))
  change (normPolynomial ell terms (inverse ell)).map (Polynomial.eval₂RingHom f y)=_ at source
  rw [← source, Polynomial.map_map]
  have composition : sigma.comp (Polynomial.eval₂RingHom f y)=
      Polynomial.eval₂RingHom (sigma.comp f) (sigma y) := by
    ext r <;> simp [RingHom.comp_apply]
  rw [composition]
  exact target

theorem root_map (ell terms : ℕ) (f : Coefficients ell →+* F) (sigma : F →+* E)
    (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x) :
    (SEAEtaUniversalNewton59.fiber ell terms (sigma y)).IsRoot (sigma x) := by
  rw [← fiber_map ell terms f sigma y]
  exact root.map

end Cryptopals.SEAEtaExpressionNaturality59
