import SEAComplexAllDiscriminant
import Mathlib.Tactic

set_option autoImplicit false

/-! The indexed prime-cyclic torus projection is surjective. Its kernel is
the already classified analytic subgroup, so the source torus modulo that
subgroup is additively isomorphic to the exact target-period torus. -/
namespace Cryptopals.SEAComplexTorusFirstIso

open SEAComplexLatticeIsogeny
open SEAComplexLatticeCoordinates
open SEAComplexLatticeNormIndex
open SEAComplexCurveKernel
open SEAComplexAllDiscriminant
open SEAComplexAllQuotientPeriods
open SEAComplexWeierstrassCurve

theorem indexedTorusProjection_surjective (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    Function.Surjective (indexedTorusProjection τ ell prime index) := by
  intro q
  induction q using Quotient.inductionOn with
  | h z =>
      refine ⟨QuotientAddGroup.mk' (integerLattice τ) z, ?_⟩
      rfl

/-- The complete quotient group, not only the zero fiber, is the target
complex torus for the indexed prime-cyclic lattice. -/
noncomputable def sourceModuloAnalyticKernelEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (ComplexTorus τ ⧸ analyticSubgroup τ ell prime index) ≃+
      (ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :=
  (QuotientAddGroup.quotientAddEquivOfEq
      (indexedTorusProjection_ker_analytic τ ell prime index).symm).trans
    (QuotientAddGroup.quotientKerEquivOfSurjective
      (indexedTorusProjection τ ell prime index)
      (indexedTorusProjection_surjective τ ell prime index))

theorem indexedEllipticPointMap_range (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    Set.range (indexedEllipticPointMap τ ell prime index) =
      Set.range (quotientCurvePoint τ ell prime index
        (quotientPeriodPair_discriminant_ne_zero τ ell index)) := by
  ext p
  constructor
  · rintro ⟨q, rfl⟩
    exact ⟨indexedTorusProjection τ ell prime index q, rfl⟩
  · rintro ⟨q, rfl⟩
    obtain ⟨s, hs⟩ := indexedTorusProjection_surjective τ ell prime index q
    exact ⟨s, by simp [indexedEllipticPointMap, indexedCurvePointMap, hs]⟩

end Cryptopals.SEAComplexTorusFirstIso
