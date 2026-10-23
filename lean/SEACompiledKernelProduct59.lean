import SEAKernelResultant59
import SEACompiledRecoveryAcceptance59
import SEACompiledSourceCurve59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! The actual kernel program has a polynomial numerator with a single
guarded denominator. Its numerator specializes to denominator times the
entire literal native kernel, including at rejected inputs (both vanish).
The determinant norm therefore records the product over all eta roots. -/
namespace Cryptopals.SEACompiledKernelProduct59

open Polynomial SEAGuardedKernelPolynomial59 SEAKernelResultant59
open SEACompiledCanonicalKernel59 SEACompiledDivisionTransfer59
open SEACompiledSourceCurve59 SEAEtaRationalExpression59 SEAEtaLocalizedNorm59
open SEAEtaConditionalTransfer59 SEACanonicalLiteralKernel59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

noncomputable def kernelNumerator (ell terms : Nat) : Polynomial (SourceRing ell) :=
  guardedPolynomial ((ell-1)/2) (fun i => kernelExpression ell terms i.val) (recoveryWitness ell terms)

noncomputable def kernelDenominator (ell terms : Nat) : SourceRing ell :=
  guardedDenominator ((ell-1)/2) (fun i => kernelExpression ell terms i.val) (recoveryWitness ell terms)

theorem kernel_numerator_specializes {F : Type*} [Field F] (ell terms : Nat)
    (f : SourceRing ell →+* F) :
    (kernelNumerator ell terms).map f = C (f (kernelDenominator ell terms)) *
      nativeKernel (f.comp (liftCoefficients ell)) (SEACompiledCanonicalKernel59.relation ell terms)
        ell (SEAEtaParameters.sourceS ell) (value f (sourceAExpression ell))
        (value f (sourceBExpression ell)) (value f (etaArgument ell)) := by
  let K := nativeKernel (f.comp (liftCoefficients ell)) (SEACompiledCanonicalKernel59.relation ell terms)
    ell (SEAEtaParameters.sourceS ell) (value f (sourceAExpression ell))
    (value f (sourceBExpression ell)) (value f (etaArgument ell))
  have covered : Good f (recoveryWitness ell terms) → ∀ i : Fin ((ell-1)/2),
      Good f (kernelExpression ell terms i.val) := fun accepted =>
    ((recovery_witness_good_iff ell terms f).mp accepted).2.2.2
  have cells : (fun i : Fin ((ell-1)/2) => value f (kernelExpression ell terms i.val)) =
      (fun i : Fin ((ell-1)/2) => K.coeff i.val) :=
    funext (fun i => evaluated_kernel_coefficient ell terms i.val f)
  rw [kernelNumerator,guarded_polynomial_map f _ _ _ covered,cells]
  obtain ⟨monic,degree⟩ := native_kernel_monic_degree (f.comp (liftCoefficients ell))
    (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
    (value f (sourceAExpression ell)) (value f (sourceBExpression ell)) (value f (etaArgument ell))
  rw [monic_polynomial_of_coefficients K _ monic degree]
  rfl

theorem kernel_denominator_nonzero_iff {F : Type*} [Field F] (ell terms : Nat)
    (f : SourceRing ell →+* F) :
    f (kernelDenominator ell terms) ≠ 0 ↔ Good f (recoveryWitness ell terms) := by
  exact guarded_denominator_nonzero_iff f _ _ _ (fun accepted =>
    ((recovery_witness_good_iff ell terms f).mp accepted).2.2.2)

theorem rejected_kernel_numerator_zero {F : Type*} [Field F] (ell terms : Nat)
    (f : SourceRing ell →+* F) (rejected : ¬ Good f (recoveryWitness ell terms)) :
    (kernelNumerator ell terms).map f = 0 ∧ f (kernelDenominator ell terms)=0 := by
  have zero : f (kernelDenominator ell terms)=0 := by
    by_contra nonzero
    exact rejected ((kernel_denominator_nonzero_iff ell terms f).mp nonzero)
  exact ⟨by simp only [kernel_numerator_specializes,zero,Polynomial.C_0,zero_mul],zero⟩

noncomputable def kernelNorm (ell terms : Nat) : Polynomial (Polynomial (Coefficients ell)) :=
  SEAKernelResultant59.norm (R := Polynomial (Coefficients ell)) (ell+1)
    (Polynomial.Bivariate.swap (R := Polynomial (Coefficients ell)) (kernelNumerator ell terms)).natDegree
    (localizedNorm ell terms) (kernelNumerator ell terms)

noncomputable def denominatorNorm (ell terms : Nat) : Polynomial (Coefficients ell) :=
  Polynomial.resultant (localizedNorm ell terms) (kernelDenominator ell terms)
    (ell+1) (kernelDenominator ell terms).natDegree

end Cryptopals.SEACompiledKernelProduct59
