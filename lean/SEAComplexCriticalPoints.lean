import SEAComplexSecantGenericAddition
import SEAComplexWeierstrassGlobalInjectivity

import Mathlib.Tactic

set_option autoImplicit false

/-! A regular zero of the Weierstrass derivative is a half-period. This
follows from global injectivity applied to z and -z, and makes the
critical set countable without a separate analytic zero-set theorem. -/
namespace Cryptopals.SEAComplexCriticalPoints

open SEAComplexPeriodPair
open SEAComplexWeierstrassGlobalInjectivity

def badCritical (α : UpperHalfPlane) : Set ℂ :=
  {z | z ∈ (basePeriodPair α).lattice ∨
    (basePeriodPair α).derivWeierstrassP z = 0}

theorem normalized_critical_is_half_period
    (α : UpperHalfPlane) (z : ℂ)
    (hz : z ∉ (basePeriodPair α).lattice)
    (hcritical : (basePeriodPair α).derivWeierstrassP z = 0) :
    2 * z ∈ (basePeriodPair α).lattice := by
  let L := basePeriodPair α
  have hneg : -z ∉ L.lattice := by
    intro h
    exact hz (by simpa using neg_mem h)
  have hp : L.weierstrassP z = L.weierstrassP (-z) := by
    rw [L.weierstrassP_neg]
  have hd : L.derivWeierstrassP z = L.derivWeierstrassP (-z) := by
    rw [L.derivWeierstrassP_neg, hcritical]
    ring
  have hperiod := normalized_equal_coordinates_imply_period α z (-z)
    hz hneg hp hd
  convert hperiod using 1; ring

theorem badCritical_countable (α : UpperHalfPlane) :
    (badCritical α).Countable := by
  let L := basePeriodPair α
  let H : Set ℂ := (fun z => 2 * z) ⁻¹' (L.lattice : Set ℂ)
  have latticeCountable : (L.lattice : Set ℂ).Countable :=
    Set.countable_coe_iff.mp (countable_of_Lindelof_of_discrete (X := L.lattice))
  have inj : Function.Injective (fun z : ℂ => 2 * z) := by
    intro z w h
    exact mul_left_cancel₀ (by norm_num : (2 : ℂ) ≠ 0) h
  have halfCountable : H.Countable := latticeCountable.preimage inj
  apply (latticeCountable.union halfCountable).mono
  intro z hz
  rcases hz with hz | hcritical
  · exact Or.inl hz
  · by_cases hregular : z ∈ L.lattice
    · exact Or.inl hregular
    · exact Or.inr (normalized_critical_is_half_period α z hregular hcritical)

end Cryptopals.SEAComplexCriticalPoints
