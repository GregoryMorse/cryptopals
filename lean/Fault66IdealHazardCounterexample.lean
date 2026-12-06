import Solution8_66
import ConcreteChallenge60Base

set_option autoImplicit false
set_option Elab.async false

/-! A diagnostic for the 1/512 per-coordinate premise in the full-width
budget. In an ideal model with independent uniform 6-bit fault outcomes
on distinct tested pairs, an accepted no-fault response for this canonical
125-bit scalar requires at least 133 safe trace outcomes and one specified
fault. Its probability is therefore at most 63^133 / 64^134, below 1/512.
This does not assert independence or distinctness for the fixed SHA source;
it shows that ideal uniformity alone cannot justify the existing premise. -/
namespace Cryptopals.Fault66IdealHazardCounterexample

def scalar : Nat := 2 ^ 124 + (2 ^ 9 - 1)

theorem scalar_is_canonical_125_bit :
    2 ^ 124 ≤ scalar ∧
    scalar < Cryptopals.ConcreteCurve.challenge60Order := by
  decide +kernel

theorem scalar_trace_has_133_fault_tests :
    (Cryptopals.FaultOracle.trace scalar 125).length = 133 := by
  decide +kernel

theorem ideal_success_below_one_in_512 :
    512 * 63 ^ 133 < 64 ^ 134 := by
  decide +kernel

end Cryptopals.Fault66IdealHazardCounterexample
