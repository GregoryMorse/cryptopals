import SEAComplexIndexedTorusInjectivity

import Mathlib.Tactic

set_option autoImplicit false

/-! The Weierstrass P function has the expected two-point fibers on the
regular domain: equal values differ by a period after choosing either the
same or opposite sign on the derivative. -/
namespace Cryptopals.SEAComplexWeierstrassFibers

open SEAComplexPeriodPair
open SEAComplexWeierstrassGlobalInjectivity

theorem normalized_weierstrassP_same_value_period_or_negative_period
    (α : UpperHalfPlane) (z w : ℂ)
    (regularZ : z ∉ (basePeriodPair α).lattice)
    (regularW : w ∉ (basePeriodPair α).lattice)
    (sameP : (basePeriodPair α).weierstrassP z =
      (basePeriodPair α).weierstrassP w) :
    z - w ∈ (basePeriodPair α).lattice ∨
      z + w ∈ (basePeriodPair α).lattice := by
  let L := basePeriodPair α
  have squareEq : L.derivWeierstrassP z ^ 2 =
      L.derivWeierstrassP w ^ 2 := by
    rw [L.derivWeierstrassP_sq z regularZ,
      L.derivWeierstrassP_sq w regularW, sameP]
  have factor : (L.derivWeierstrassP z - L.derivWeierstrassP w) *
      (L.derivWeierstrassP z + L.derivWeierstrassP w) = 0 := by
    calc
      _ = L.derivWeierstrassP z ^ 2 - L.derivWeierstrassP w ^ 2 := by ring
      _ = 0 := sub_eq_zero.mpr squareEq
  rcases mul_eq_zero.mp factor with sameDerivative | oppositeDerivative
  · exact Or.inl (normalized_equal_coordinates_imply_period α z w
      regularZ regularW (by simpa using sameP)
      (sub_eq_zero.mp sameDerivative))
  · have regularNegW : -w ∉ L.lattice := by
      intro h
      exact regularW (by simpa using neg_mem h)
    have samePNeg : L.weierstrassP z = L.weierstrassP (-w) := by
      rw [L.weierstrassP_neg]
      exact sameP
    have sameDerivativeNeg : L.derivWeierstrassP z =
        L.derivWeierstrassP (-w) := by
      rw [L.derivWeierstrassP_neg]
      linear_combination oppositeDerivative
    have period := normalized_equal_coordinates_imply_period α z (-w)
      regularZ regularNegW samePNeg sameDerivativeNeg
    exact Or.inr (by simpa only [sub_neg_eq_add] using period)

end Cryptopals.SEAComplexWeierstrassFibers
