import ConcreteBiasedECDSA62
import Mathlib.Tactic.NormNum

set_option autoImplicit false

/-! Numerical comparison only. The partial-nonce literature's asymptotic
1/q failure term is not a transferred law for our actual sampler/reducer.
Even if it applied, one such term would exceed the engineering target for
this exact subgroup. A squared term would suffice arithmetically; obtaining
that term still requires a matching algorithm and independent trial law. -/
namespace Cryptopals.LatticeProbabilityBoundary62

theorem actual_modulus_positive : 0 < ConcreteBiasedECDSA62.q := by decide

theorem inverse_order_exceeds_target :
    (1 : Rat) / 2 ^ 128 < (1 : Rat) / (ConcreteBiasedECDSA62.q : Rat) := by
  norm_num [ConcreteBiasedECDSA62.q]

theorem squared_inverse_order_within_target :
    ((1 : Rat) / (ConcreteBiasedECDSA62.q : Rat)) ^ 2 ≤ (1 : Rat) / 2 ^ 128 := by
  norm_num [ConcreteBiasedECDSA62.q]

end Cryptopals.LatticeProbabilityBoundary62
