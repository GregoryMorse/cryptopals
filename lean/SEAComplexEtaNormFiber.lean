import SEAComplexEtaQuotientCoordinates
import SEAComplexLatticeNormIndex
import Mathlib.Tactic

/-! The proved finite SEA generator is the analytic eta norm over all
prime-index complex quotient period lattices. Each factor uses the actual
ordinary or Fricke target parameter, and repeated values are retained. -/
namespace Cryptopals.SEAComplexEtaNormFiber

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexEtaQuotientCoordinates

theorem assembled_generator_eq_quotient_period_norm
    (zeta : ℂˣ) (ell verificationTerms : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (τ : UpperHalfPlane) :
    SEAEtaNewton.assemble
      (fun i => ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i+1),
        SEAEtaFiniteGeneratorBridge.finiteExtractedCoefficient
          zeta ell i verificationTerms k *
          (SEAEtaJAnalytic.analyticJQuotient τ)^(
            SEAEtaPolynomialSeries.sourceWeight ell i-k)) (ell+1) =
      ∏ M : PrimeSuperlattices τ ell,
        (Polynomial.X - Polynomial.C
          (SEAEtaFricke.analyticEtaQuotient
            (quotientAnalyticParameter τ ell
              ((analyticSuperlatticeEquiv τ ell prime).symm M)) ell
            (SEAEtaParameters.sourceS ell))) := by
  simpa only [conjugate_eq_quotient_parameter] using
    (assembled_finite_generator_eq_superlattice_norm
      zeta ell verificationTerms prime primitive τ)

end Cryptopals.SEAComplexEtaNormFiber
