import SEAComplexCriticalPoints

import Mathlib.Tactic

set_option autoImplicit false

/-! The generic analytic secant theorem stated directly for the actual
normalized torus map. This is the bridge used to remove exceptional pairs
by choosing an auxiliary point outside countably many bad translates. -/
namespace Cryptopals.SEAComplexGenericTorusAddition

open SEAComplexPeriodPair
open SEAComplexAnalyticPointCompatibility
open SEAComplexSecantGlobalAddition
open SEAComplexSecantGenericAddition

theorem normalized_torus_add_on_secant_domain
    (α : UpperHalfPlane) (w z : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hcritical : (basePeriodPair α).derivWeierstrassP w ≠ 0)
    (hz : z ∈ secantDomain α w) :
    normalizedTorusPoint α
        (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup (w + z)) =
      normalizedTorusPoint α
          (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup w) +
        normalizedTorusPoint α
          (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup z) := by
  have hdata := secantDomain_regular α w z hw hz
  rw [normalizedTorusPoint_mk_regular α (w + z) hdata.2.1,
    normalizedTorusPoint_mk_regular α w hw,
    normalizedTorusPoint_mk_regular α z hdata.1]
  rw [add_comm (normalizedPoint α w hw) (normalizedPoint α z hdata.1)]
  exact normalized_point_add_on_secant_domain α w z hw hcritical hz

end Cryptopals.SEAComplexGenericTorusAddition
