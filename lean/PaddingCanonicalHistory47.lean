import PaddingCanonicalMultiplier47

set_option autoImplicit false

namespace Cryptopals.PaddingCanonicalHistory47

open PaddingIntervals PaddingOracleHistory PaddingOracleHostMerge
open PaddingCanonicalMultiplier47 PaddingQuotientWidth47

/-- The capacity-bounded canonical transition preserves the controller's
    exact history representation for every admissible candidate. -/
theorem canonical_step_represents
    (state : PaddingOracleSourceTrace.State) (history : List Int)
    (selection : PaddingSourceSingle.Search)
    (hit witness modulus b : Int)
    (positiveHit : 0 < hit) (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (old : Represents state.intervals history modulus b)
    (accepted : PrefixAccepted (witness * hit) modulus b) :
    Represents
      (canonicalSelectedStep modulus b state selection hit).after
      (hit :: history) modulus b := by
  have original := refine_represents state.intervals history hit modulus b
    positiveHit positiveModulus positiveB threeB old
  have same := canonicalSelectedStep_membership modulus b state selection
    hit witness positiveHit positiveModulus positiveB threeB accepted
  intro message range
  rw [(same message range.1)]
  exact original message range

/-- A normalized step keeps the history invariant, bounds retained interval
    storage by the previous interval capacity, and preserves the existing
    query and multiplier state updates. This is a one-step theorem; the
    executable controller still takes its original refinement transition. -/
theorem canonical_next_state_frame
    (state : PaddingOracleSourceTrace.State) (history : List Int)
    (selection : PaddingSourceSingle.Search)
    (hit witness modulus b : Int)
    (positiveHit : 0 < hit) (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (valid : ∀ interval ∈ state.intervals, interval.1 ≤ interval.2)
    (old : Represents state.intervals history modulus b)
    (accepted : PrefixAccepted (witness * hit) modulus b) :
    let next := PaddingOracleSourceTrace.nextState state
      (canonicalSelectedStep modulus b state selection hit)
    Represents next.intervals (hit :: history) modulus b ∧
      next.intervals.length ≤ intervalCapacity state.intervals ∧
      next.queries = state.queries + selection.calls ∧
      next.previous = some hit := by
  have represented := canonical_step_represents state history selection
    hit witness modulus b positiveHit positiveModulus positiveB threeB
    old accepted
  have capacity := canonicalSelectedStep_capacity modulus b state selection
    hit valid positiveModulus (by omega : b ≤ modulus)
  exact ⟨represented, capacity, rfl, rfl⟩

end Cryptopals.PaddingCanonicalHistory47
