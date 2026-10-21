import SEAComplexAnalyticPointCompatibility
import Mathlib.Tactic

set_option autoImplicit false

/-! The proved torus/curve commuting square reduces every indexed SEA
analytic uniformization obligation to the one normalized Weierstrass map.
The analytic addition law and bijectivity themselves are not assumed here
as global axioms; they remain explicit premises until proved. -/
namespace Cryptopals.SEAComplexUniformizationReduction

open SEAComplexAnalyticPointCompatibility
open SEAComplexWeierstrassTorusScale
open SEAComplexFrickeAddition
open SEAComplexEtaQuotientCoordinates
open SEAComplexAllQuotientPeriods
open SEAComplexPeriodPair

theorem quotient_add_of_normalized_add (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell))
    (normalized_add : ∀ a b :
      ℂ ⧸ (basePeriodPair (quotientAnalyticParameter τ ell index)).lattice.toAddSubgroup,
      normalizedTorusPoint (quotientAnalyticParameter τ ell index) (a + b) =
        normalizedTorusPoint (quotientAnalyticParameter τ ell index) a +
        normalizedTorusPoint (quotientAnalyticParameter τ ell index) b)
    (q r : ℂ ⧸ (quotientPeriodPair τ ell index).lattice.toAddSubgroup) :
    quotientTorusPoint τ ell index (q + r) =
      quotientTorusPoint τ ell index q + quotientTorusPoint τ ell index r := by
  let f := indexedTorusScaleAddEquiv τ ell index
  let e := indexedPointAddEquiv τ ell index
  apply e.injective
  calc
    e (quotientTorusPoint τ ell index (q + r)) =
        normalizedTorusPoint (quotientAnalyticParameter τ ell index)
          (f (q + r)) := indexed_analytic_torus_point_commutes τ ell index (q + r)
    _ = normalizedTorusPoint (quotientAnalyticParameter τ ell index)
          (f q + f r) := by rw [map_add]
    _ = normalizedTorusPoint (quotientAnalyticParameter τ ell index) (f q) +
          normalizedTorusPoint (quotientAnalyticParameter τ ell index) (f r) :=
      normalized_add (f q) (f r)
    _ = e (quotientTorusPoint τ ell index q) +
          e (quotientTorusPoint τ ell index r) := by
      rw [indexed_analytic_torus_point_commutes,
        indexed_analytic_torus_point_commutes]
    _ = e (quotientTorusPoint τ ell index q +
          quotientTorusPoint τ ell index r) := (e.map_add _ _).symm

theorem quotient_bijective_of_normalized_bijective (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell))
    (normalized_bijective : Function.Bijective
      (normalizedTorusPoint (quotientAnalyticParameter τ ell index))) :
    Function.Bijective (quotientTorusPoint τ ell index) := by
  let f := indexedTorusScaleAddEquiv τ ell index
  let e := indexedPointAddEquiv τ ell index
  constructor
  · intro q r equal
    apply f.injective
    apply normalized_bijective.1
    calc
      normalizedTorusPoint (quotientAnalyticParameter τ ell index) (f q) =
          e (quotientTorusPoint τ ell index q) :=
        (indexed_analytic_torus_point_commutes τ ell index q).symm
      _ = e (quotientTorusPoint τ ell index r) := by rw [equal]
      _ = normalizedTorusPoint (quotientAnalyticParameter τ ell index) (f r) :=
        indexed_analytic_torus_point_commutes τ ell index r
  · intro p
    obtain ⟨a, ha⟩ := normalized_bijective.2 (e p)
    refine ⟨f.symm a, ?_⟩
    apply e.injective
    calc
      e (quotientTorusPoint τ ell index (f.symm a)) =
          normalizedTorusPoint (quotientAnalyticParameter τ ell index)
            (f (f.symm a)) :=
        indexed_analytic_torus_point_commutes τ ell index (f.symm a)
      _ = normalizedTorusPoint (quotientAnalyticParameter τ ell index) a := by
        rw [f.apply_symm_apply]
      _ = e p := ha

end Cryptopals.SEAComplexUniformizationReduction
