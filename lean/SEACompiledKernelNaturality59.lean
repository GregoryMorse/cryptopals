import SEACompiledSourceCurve59
import SEAEtaExpressionNaturality59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The actual computed kernel commutes with every field embedding.
In characteristic p this gives coefficient Frobenius and preservation
of the recovery witness, before any eta-root/kernel bijection is assumed. -/
namespace Cryptopals.SEACompiledKernelNaturality59

open Polynomial SEAEtaLocalizedNorm59 SEAEtaRationalExpression59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEAEtaExpressionNaturality59

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

variable {F E : Type*} [Field F] [Field E]

theorem specialized_kernel_coefficient (ell terms degree : ℕ)
    (f : Coefficients ell →+* F) (x y : F) :
    value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (kernelExpression ell terms degree)=(specializedKernel ell terms f x y).coeff degree := by
  rw [evaluated_kernel_coefficient]
  obtain ⟨scalarMap, etaValue, _, aValue, bValue⟩ := specialized_argument_values ell f x y
  rw [scalarMap, etaValue, aValue, bValue]
  rfl

theorem specialized_kernel_map (ell terms : ℕ) (f : Coefficients ell →+* F)
    (sigma : F →+* E) (x y : F) :
    (specializedKernel ell terms f x y).map sigma=
      specializedKernel ell terms (sigma.comp f) (sigma x) (sigma y) := by
  apply Polynomial.ext
  intro degree
  rw [Polynomial.coeff_map, ← specialized_kernel_coefficient ell terms degree f x y,
    map_expression_value, nested_evaluation_comp,
    specialized_kernel_coefficient ell terms degree (sigma.comp f) (sigma x) (sigma y)]

theorem recovery_witness_map_iff (ell terms : ℕ) (f : Coefficients ell →+* F)
    (sigma : F →+* E) (x y : F) :
    Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom (sigma.comp f) (sigma y)) (sigma x))
        (recoveryWitness ell terms) ↔
      Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) (recoveryWitness ell terms) := by
  rw [← nested_evaluation_comp]
  exact good_comp_iff _ sigma _

theorem frobenius_kernel (p ell terms : ℕ) [Fact (Nat.Prime p)] [CharP F p]
    (f : Coefficients ell →+* F) (x y : F) :
    (specializedKernel ell terms f x y).map (frobenius F p)=
      specializedKernel ell terms f (x^p) (y^p) := by
  rw [specialized_kernel_map, coefficient_maps_unique ell ((frobenius F p).comp f) f]
  rfl

theorem frobenius_recovery_iff (p ell terms : ℕ) [Fact (Nat.Prime p)] [CharP F p]
    (f : Coefficients ell →+* F) (x y : F) :
    Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f (y^p)) (x^p))
        (recoveryWitness ell terms) ↔
      Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) (recoveryWitness ell terms) := by
  have invariant := recovery_witness_map_iff ell terms f (frobenius F p) x y
  rw [coefficient_maps_unique ell ((frobenius F p).comp f) f] at invariant
  exact invariant

end Cryptopals.SEACompiledKernelNaturality59
