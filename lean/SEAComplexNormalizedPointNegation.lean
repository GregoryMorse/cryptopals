import SEAComplexAnalyticPointCompatibility
import Mathlib.Tactic

set_option autoImplicit false

/-! The normalized Weierstrass point map preserves the identity and
inverses. Arbitrary addition remains the main analytic uniformization
obligation. -/
namespace Cryptopals.SEAComplexNormalizedPointNegation

open SEAComplexAnalyticPointCompatibility
open SEAComplexPeriodPair
open SEAComplexJInvariant

theorem normalizedTorusPoint_zero (α : UpperHalfPlane) :
    normalizedTorusPoint α 0 = 0 := by
  change normalizedTorusPoint α
    (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup 0) = 0
  exact normalizedTorusPoint_mk_lattice α 0 (zero_mem _)

theorem normalizedTorusPoint_neg (α : UpperHalfPlane)
    (q : ℂ ⧸ (basePeriodPair α).lattice.toAddSubgroup) :
    normalizedTorusPoint α (-q) = -normalizedTorusPoint α q := by
  induction q using Quotient.inductionOn with
  | h z =>
      change normalizedTorusPoint α
          (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup (-z)) =
        -normalizedTorusPoint α
          (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup z)
      by_cases hz : z ∈ (basePeriodPair α).lattice
      · have hneg : -z ∈ (basePeriodPair α).lattice := neg_mem hz
        rw [normalizedTorusPoint_mk_lattice α (-z) hneg,
          normalizedTorusPoint_mk_lattice α z hz]
        rfl
      · have hneg : -z ∉ (basePeriodPair α).lattice := by
          intro h
          exact hz (by simpa using (neg_mem h))
        rw [normalizedTorusPoint_mk_regular α (-z) hneg,
          normalizedTorusPoint_mk_regular α z hz]
        change normalizedPoint α (-z) hneg =
          WeierstrassCurve.Affine.Point.neg (normalizedPoint α z hz)
        simp [normalizedPoint, WeierstrassCurve.Affine.Point.mk,
          (basePeriodPair α).weierstrassP_neg,
          (basePeriodPair α).derivWeierstrassP_neg,
          WeierstrassCurve.Affine.Point.neg,
          WeierstrassCurve.Affine.negY, sourceCurve]
        ring

end Cryptopals.SEAComplexNormalizedPointNegation
