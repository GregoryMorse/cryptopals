import SEAComplexAllQuotientPeriods
import Mathlib.Analysis.SpecialFunctions.Elliptic.Weierstrass
import Mathlib.Tactic

/-! Weierstrass periodicity and the cubic equation at every exact prime
quotient period lattice. This does not assert that the Weierstrass map is a
bijective analytic uniformization of the quotient torus. -/
namespace Cryptopals.SEAComplexAllWeierstrass

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods

theorem quotient_weierstrassP_periodic (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (z w : ℂ) (period : w ∈ (analyticSuperlatticeEquiv τ ell prime index).val) :
    (quotientPeriodPair τ ell index).weierstrassP (z+w) =
      (quotientPeriodPair τ ell index).weierstrassP z := by
  have belongs : w ∈ (quotientPeriodPair τ ell index).lattice := by
    change w ∈ (quotientPeriodPair τ ell index).lattice.toAddSubgroup
    rw [quotient_period_lattice_eq_superlattice τ ell prime index]
    exact period
  exact (quotientPeriodPair τ ell index).weierstrassP_add_coe z ⟨w, belongs⟩

theorem quotient_weierstrass_curve_equation (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (z : ℂ) (regular : z ∉ (analyticSuperlatticeEquiv τ ell prime index).val) :
    (quotientPeriodPair τ ell index).derivWeierstrassP z ^ 2 =
      4 * (quotientPeriodPair τ ell index).weierstrassP z ^ 3 -
      (quotientPeriodPair τ ell index).g₂ *
        (quotientPeriodPair τ ell index).weierstrassP z -
      (quotientPeriodPair τ ell index).g₃ := by
  have outside : z ∉ (quotientPeriodPair τ ell index).lattice := by
    change z ∉ (quotientPeriodPair τ ell index).lattice.toAddSubgroup
    rw [quotient_period_lattice_eq_superlattice τ ell prime index]
    exact regular
  exact (quotientPeriodPair τ ell index).derivWeierstrassP_sq z outside

end Cryptopals.SEAComplexAllWeierstrass
