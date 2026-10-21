import SEAComplexEllipticKernelComplete
import SEAComplexEtaNormFiber

import Mathlib.Tactic

set_option autoImplicit false

/-! The finite SEA eta generator is the norm over the actual order-ell
subgroups of the source complex elliptic curve. The index of each factor
is its analytic quotient isogeny's exact source-curve kernel. -/
namespace Cryptopals.SEAComplexEllipticEtaNorm

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexTorusAllCyclic
open SEAComplexMarkedKernel
open SEAComplexMarkedKernelIndex
open SEAComplexMarkedIsogeny
open SEAComplexEllipticKernelComplete
open SEAComplexEtaQuotientCoordinates
open SEAEtaPrimeCosets

noncomputable def indexedEllipticKernelEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) :
    Option (Fin ell) ≃ EllipticOrderEllSubgroups τ ell :=
  ((negIndexEquiv ell).trans (primeCosetEquiv ell prime)).trans
    (cosetEllipticKernelEquiv τ ell prime)

noncomputable instance (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] :
    Fintype (EllipticOrderEllSubgroups τ ell) :=
  Fintype.ofEquiv (Option (Fin ell))
    (indexedEllipticKernelEquiv τ ell Fact.out)

theorem indexedEllipticKernelEquiv_val (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    ((indexedEllipticKernelEquiv τ ell prime) index).val =
      (indexedCurveHom τ ell prime index).ker := by
  rw [indexedCurveHom_ker]
  change ((cosetAllTorusFiberEquiv τ ell prime)
      (cosetOfAnalyticIndex ell prime index)).val.map
        (sourceTorusCurveAddEquiv τ).toAddMonoidHom = _
  rw [← analyticSubgroup_eq_coset_kernel]

theorem finite_generator_eq_elliptic_kernel_norm
    (zeta : ℂˣ) (ell verificationTerms : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (τ : UpperHalfPlane) :
    SEAEtaNewton.assemble
      (fun i => ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i+1),
        SEAEtaFiniteGeneratorBridge.finiteExtractedCoefficient
          zeta ell i verificationTerms k *
          (SEAEtaJAnalytic.analyticJQuotient τ)^(
            SEAEtaPolynomialSeries.sourceWeight ell i-k)) (ell+1) =
      ∏ H : EllipticOrderEllSubgroups τ ell,
        (Polynomial.X - Polynomial.C
          (SEAEtaFricke.analyticEtaQuotient
            (quotientAnalyticParameter τ ell
              ((indexedEllipticKernelEquiv τ ell prime).symm H)) ell
            (SEAEtaParameters.sourceS ell))) := by
  rw [SEAEtaAnalyticNorm.assembled_finite_generator_eq_conjugate_norm
    zeta ell verificationTerms prime primitive τ]
  calc
    (∏ index : Option (Fin ell),
      (Polynomial.X - Polynomial.C
        (SEAEtaAnalyticNorm.conjugate ell τ index))) =
        ∏ index : Option (Fin ell),
          (Polynomial.X - Polynomial.C
            (SEAEtaFricke.analyticEtaQuotient
              (quotientAnalyticParameter τ ell index) ell
              (SEAEtaParameters.sourceS ell))) := by
      apply Finset.prod_congr rfl
      intro index _
      rw [conjugate_eq_quotient_parameter]
    _ = ∏ H : EllipticOrderEllSubgroups τ ell,
          (Polynomial.X - Polynomial.C
            (SEAEtaFricke.analyticEtaQuotient
              (quotientAnalyticParameter τ ell
                ((indexedEllipticKernelEquiv τ ell prime).symm H)) ell
              (SEAEtaParameters.sourceS ell))) := by
      apply Fintype.prod_equiv (indexedEllipticKernelEquiv τ ell prime)
      intro index
      simp

/-- Over the complex numbers, the generator's roots are precisely the
eta values of actual order-`ell` elliptic quotient kernels. Distinct kernels
may have the same value; the preceding norm equality retains multiplicity. -/
theorem finite_generator_root_iff_elliptic_kernel
    (zeta : ℂˣ) (ell verificationTerms : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (τ : UpperHalfPlane)
    (value : ℂ) :
    Polynomial.IsRoot
      (SEAEtaNewton.assemble
        (fun i => ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i+1),
          SEAEtaFiniteGeneratorBridge.finiteExtractedCoefficient
            zeta ell i verificationTerms k *
            (SEAEtaJAnalytic.analyticJQuotient τ)^(
              SEAEtaPolynomialSeries.sourceWeight ell i-k)) (ell+1)) value ↔
      ∃ H : EllipticOrderEllSubgroups τ ell,
        value = SEAEtaFricke.analyticEtaQuotient
          (quotientAnalyticParameter τ ell
            ((indexedEllipticKernelEquiv τ ell prime).symm H)) ell
          (SEAEtaParameters.sourceS ell) := by
  rw [finite_generator_eq_elliptic_kernel_norm
    zeta ell verificationTerms prime primitive τ]
  simp only [Polynomial.IsRoot, Polynomial.eval_prod, Polynomial.eval_sub,
    Polynomial.eval_X, Polynomial.eval_C, Finset.prod_eq_zero_iff,
    Finset.mem_univ, true_and, sub_eq_zero]

end Cryptopals.SEAComplexEllipticEtaNorm
