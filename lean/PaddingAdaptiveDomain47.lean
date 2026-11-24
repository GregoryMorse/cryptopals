import PaddingAdaptiveCanonical47

set_option autoImplicit false

namespace Cryptopals.PaddingAdaptiveDomain47

open PaddingIntervals PaddingOracleHostMerge PaddingWindowRefine47
open PaddingAdaptiveRefine47 PaddingAdaptiveCanonical47
open PaddingWindowWork47
open PaddingSourceController PaddingOracleSourceTrace

/-- Clipping every nonempty window proposal to its input interval preserves
    the controller's interval geometry, independently of the target window. -/
theorem windowRawRefine_domain (b multiplier modulus lower upper : Int)
    (intervals : List Interval) (domain : IntervalDomain b intervals) :
    IntervalDomain b (windowRawRefine intervals multiplier modulus lower upper) := by
  intro proposal member
  obtain ⟨interval, original, localMember⟩ := List.mem_flatMap.mp member
  obtain ⟨quotient, _, retained⟩ := List.mem_filterMap.mp localMember
  have old := domain interval original
  unfold windowRetain at retained
  dsimp only at retained
  split at retained
  · rename_i nonempty
    have same := Option.some.inj retained
    subst proposal
    refine ⟨?_, nonempty, ?_⟩
    · exact Int.le_trans old.1 (Int.le_max_left _ _)
    · exact Int.lt_of_le_of_lt (Int.min_le_left _ _) old.2.2
  · cases retained

theorem windowRefine_domain (b multiplier modulus lower upper : Int)
    (intervals : List Interval) (domain : IntervalDomain b intervals) :
    IntervalDomain b (windowRefine intervals multiplier modulus lower upper) := by
  have raw := windowRawRefine_domain b multiplier modulus lower upper
    intervals domain
  have sorted : IntervalDomain b
      (sortIntervals (windowRawRefine intervals multiplier modulus lower upper)) := by
    intro interval member
    exact raw interval ((sortIntervals_mem _ _).mp member)
  have folded := merge_fold_domain b _ [] sorted
    (by intro interval member; cases member)
  intro interval member
  exact folded interval (by simpa only [windowRefine, mergeSorted,
    List.mem_reverse] using member)

theorem adaptiveRefine_domain (b multiplier modulus : Int)
    (intervals : List Interval) (domain : IntervalDomain b intervals) :
    IntervalDomain b (adaptiveRefine intervals multiplier modulus b) := by
  by_cases chooseSigned :
      signedProposalCount intervals (modulus - multiplier) modulus b <
        PaddingRefinementWork47.proposalCount intervals multiplier modulus b
  · rw [adaptiveRefine, ite_eq_left chooseSigned]
    exact windowRefine_domain b (modulus - multiplier) modulus
      (modulus - 3 * b + 1) (modulus - 2 * b) intervals domain
  · rw [adaptiveRefine, ite_eq_right chooseSigned]
    exact refine_domain b modulus multiplier intervals domain

theorem adaptiveCanonicalRefine_domain (b multiplier modulus : Int)
    (intervals : List Interval) (domain : IntervalDomain b intervals) :
    IntervalDomain b (adaptiveCanonicalRefine intervals multiplier modulus b) := by
  exact adaptiveRefine_domain b (multiplier % modulus) modulus intervals domain

theorem adaptiveCanonical_selected_step_domain (modulus b : Int)
    (state : State) (selection : PaddingSourceSingle.Search) (hit : Int)
    (domain : StateDomain b state) (positiveHit : 0 < hit) :
    StateDomain b (nextState state
      (adaptiveCanonicalSelectedStep modulus b state selection hit)) := by
  refine ⟨adaptiveCanonicalRefine_domain b hit modulus state.intervals domain.1,
    ?_⟩
  intro previous equal
  change some hit = some previous at equal
  have same := Option.some.inj equal
  omega

end Cryptopals.PaddingAdaptiveDomain47
