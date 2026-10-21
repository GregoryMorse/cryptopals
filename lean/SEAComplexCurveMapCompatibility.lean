import SEAComplexIndexedAddition
import SEAComplexAllDiscriminant

import Mathlib.Tactic

set_option autoImplicit false

/-! Identify the older source-to-curve map's superlattice quotient with
the now-proved analytic group isomorphism on the exact period torus. -/
namespace Cryptopals.SEAComplexCurveMapCompatibility

open SEAComplexPeriodPair
open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods
open SEAComplexWeierstrassDescent
open SEAComplexWeierstrassCurve
open SEAComplexAnalyticPointCompatibility
open SEAComplexAllDiscriminant
open SEAComplexCurveKernel
open SEAComplexIndexedAddition

noncomputable def superToPeriod (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) ≃+
      (ℂ ⧸ (quotientPeriodPair τ ell index).lattice.toAddSubgroup) :=
  QuotientAddGroup.quotientAddEquivOfEq
    (quotient_period_lattice_eq_superlattice τ ell prime index).symm

theorem superToPeriod_mk (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) (z : ℂ) :
    superToPeriod τ ell prime index
        (QuotientAddGroup.mk' (analyticSuperlatticeEquiv τ ell prime index).val z) =
      QuotientAddGroup.mk' (quotientPeriodPair τ ell index).lattice.toAddSubgroup z := by
  rfl

theorem quotient_curve_point_compatibility (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :
    quotientCurvePoint τ ell prime index
        (quotientPeriodPair_discriminant_ne_zero τ ell index) q =
      quotientTorusPoint τ ell index (superToPeriod τ ell prime index q) := by
  induction q using Quotient.inductionOn with
  | h z =>
    change quotientCurvePoint τ ell prime index
        (quotientPeriodPair_discriminant_ne_zero τ ell index)
          (QuotientAddGroup.mk' (analyticSuperlatticeEquiv τ ell prime index).val z) =
      quotientTorusPoint τ ell index
        (superToPeriod τ ell prime index
          (QuotientAddGroup.mk' (analyticSuperlatticeEquiv τ ell prime index).val z))
    rw [superToPeriod_mk]
    by_cases hz : z ∈ (quotientPeriodPair τ ell index).lattice
    · have hs : z ∈ (analyticSuperlatticeEquiv τ ell prime index).val := by
        rw [← quotient_period_lattice_eq_superlattice τ ell prime index]
        exact hz
      have hzero : QuotientAddGroup.mk'
          (analyticSuperlatticeEquiv τ ell prime index).val z = 0 := by
        apply QuotientAddGroup.eq_iff_sub_mem.mpr
        simpa using hs
      rw [hzero, quotientCurvePoint_zero,
        quotientTorusPoint_mk_lattice τ ell index z hz]
    · have hs : z ∉ (analyticSuperlatticeEquiv τ ell prime index).val := by
        rw [← quotient_period_lattice_eq_superlattice τ ell prime index]
        exact hz
      have hne : QuotientAddGroup.mk'
          (analyticSuperlatticeEquiv τ ell prime index).val z ≠ 0 := by
        intro h
        apply hs
        have hm := QuotientAddGroup.eq_iff_sub_mem.mp h
        simpa using hm
      rw [quotientTorusPoint_mk_regular τ ell index z hz]
      simp only [quotientCurvePoint, dite_eq_right hne,
        quotientPoint, WeierstrassCurve.Affine.Point.mk,
        quotientP_mk, quotientPDerivative_mk]

end Cryptopals.SEAComplexCurveMapCompatibility
