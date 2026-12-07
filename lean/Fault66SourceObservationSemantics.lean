import Fault66SourcePairEnvelope
import Fault66Classifier
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Connect the source-shaped coefficient pair requirements to the actual
group-operation classifier and victim oracle. This is a deterministic
semantic bridge: it assumes explicit clear/fault values on the listed pairs
and does not assert a probability law for the host hash. -/
namespace Cryptopals.Fault66SourceObservationSemantics

open Cryptopals.FaultOracle
open Cryptopals.Fault66SourcePairEnvelope

theorem required_clear_gives_victim_no_fault {G : Type} [AddCommGroup G]
    (fault : G → G → Bool) (base : G)
    (known fullBits : List Bool) (targeted : Bool)
    (clear : ∀ pair ∈ requiredClearPairs known fullBits targeted,
      fault (pair.1 • base) (pair.2 • base) = false) :
    oracle fault base base fullBits = true := by
  have traceClear : ∀ pair ∈ operationTrace 1 fullBits,
      fault (pair.1 • base) (pair.2 • base) = false := by
    intro pair membership
    exact clear pair (by simp [requiredClearPairs, membership])
  have traceResult :
      noFaultOnTrace (faultOnCoefficients fault base)
        (operationTrace 1 fullBits) = true := by
    unfold noFaultOnTrace
    apply List.all_eq_true.mpr
    intro pair membership
    simp [faultOnCoefficients, traceClear pair membership]
  simpa only [one_nsmul] using
    (groupOracle_eq_trace fault base 1 fullBits).trans traceResult

theorem required_pair_pattern_gives_accepted_observation
    {G : Type} [AddCommGroup G]
    (fault : G → G → Bool) (base : G)
    (known later : List Bool) (actual targeted next : Bool)
    (clear : ∀ pair ∈ requiredClearPairs known
      (known ++ actual :: next :: later) targeted,
      fault (pair.1 • base) (pair.2 • base) = false)
    (targetFault :
      let pair := targetedPair (coefficient 1 known) targeted
      fault (pair.1 • base) (pair.2 • base) = true) :
    classify fault base known = some targeted ∧
      oracle fault base base (known ++ actual :: next :: later) = true := by
  let fullBits := known ++ actual :: next :: later
  let value := coefficient 1 known
  have victim := required_clear_gives_victim_no_fault
    fault base known fullBits targeted clear
  have prefixClear : oracle fault base base known = true :=
    oracle_prefix_clear fault base known (actual :: next :: later) victim
  have state : afterPrefix base base known = value • base := by
    simpa only [one_nsmul] using afterPrefix_nsmul base 1 known
  have doubled : (value • base) + (value • base) =
      (2 * value) • base := by
    rw [← add_nsmul]
    congr 1
    omega
  have currentClear : fault (value • base) (value • base) = false := by
    apply clear (value, value)
    simp [requiredClearPairs, value]
  have additionClear : fault ((2 * value) • base) base = false := by
    have listed : (2 * value, 1) ∈
        requiredClearPairs known fullBits targeted := by
      simp [requiredClearPairs, value]
    simpa only [one_nsmul] using clear (2 * value, 1) listed
  have otherClear :
      let pair := targetedPair value (!targeted)
      fault (pair.1 • base) (pair.2 • base) = false := by
    apply clear (targetedPair value (!targeted))
    simp [requiredClearPairs, value]
  constructor
  · cases targeted with
    | false =>
        apply classify_zero fault base known prefixClear
        · simpa only [state] using currentClear
        · simpa only [state, doubled] using additionClear
        · simpa [state, advance_nsmul, targetedPair] using targetFault
        · simpa [state, advance_nsmul, targetedPair] using otherClear
    | true =>
        apply classify_one fault base known prefixClear
        · simpa only [state] using currentClear
        · simpa only [state, doubled] using additionClear
        · simpa [state, advance_nsmul, targetedPair] using otherClear
        · simpa [state, advance_nsmul, targetedPair] using targetFault
  · exact victim

end Cryptopals.Fault66SourceObservationSemantics
