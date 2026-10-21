import SEAComplexJInvariant
import SEAComplexEtaNormFiber
import Mathlib.Tactic

set_option autoImplicit false

/-! The finite SEA Newton generator is a polynomial in the actual algebraic
`j` of the source Weierstrass curve. Its proved analytic norm has one factor
for each exact prime-index quotient period lattice, retaining multiplicity. -/
namespace Cryptopals.SEAComplexJNormBridge

theorem assembled_generator_eq_source_curve_j_quotient_period_norm
    (zeta : ℂˣ) (ell verificationTerms : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (τ : UpperHalfPlane) :
    SEAEtaNewton.assemble
      (fun i => ∑ k ∈ Finset.range
          (SEAEtaPolynomialSeries.sourceWeight ell i + 1),
        SEAEtaFiniteGeneratorBridge.finiteExtractedCoefficient
          zeta ell i verificationTerms k *
          (SEAComplexJInvariant.sourceCurve τ).j ^
            (SEAEtaPolynomialSeries.sourceWeight ell i - k))
      (ell + 1) =
    ∏ M : SEAComplexLatticeIsogeny.PrimeSuperlattices τ ell,
      (Polynomial.X - Polynomial.C
        (SEAEtaFricke.analyticEtaQuotient
          (SEAComplexEtaQuotientCoordinates.quotientAnalyticParameter
            τ ell
            ((SEAComplexLatticeNormIndex.analyticSuperlatticeEquiv
              τ ell prime).symm M))
          ell (SEAEtaParameters.sourceS ell))) := by
  simpa only [SEAComplexJInvariant.sourceCurve_j] using
    (SEAComplexEtaNormFiber.assembled_generator_eq_quotient_period_norm
      zeta ell verificationTerms prime primitive τ)

end Cryptopals.SEAComplexJNormBridge
