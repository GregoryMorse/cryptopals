import PaddingSignedMultiReadout47
import PaddingAdaptiveDomain47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingMergedSeparation47

open PaddingIntervals PaddingOracleHistory PaddingOracleHostMerge PaddingWindowRefine47
open PaddingSourceController PaddingAdaptiveDomain47
open PaddingAdaptiveRefine47 PaddingAdaptiveCanonical47
open PaddingWindowWork47
open PaddingSignedMultiReadout47

def ReverseSeparated (intervals : List Interval) : Prop :=
  intervals.Pairwise (fun later earlier => earlier.2 < later.1)

theorem merge_step_reverse_separated (reversed : List Interval)
    (next : Interval) (separated : ReverseSeparated reversed)
    (before : ∀ previous ∈ reversed, previous.1 ≤ next.1) :
    ReverseSeparated (mergeStep reversed next) := by
  cases reversed with
  | nil => simp [mergeStep, ReverseSeparated]
  | cons previous done =>
    have parts := List.pairwise_cons.mp separated
    by_cases touches : next.1 ≤ previous.2 + 1
    · simp only [mergeStep, touches, ite_true]
      exact List.pairwise_cons.mpr ⟨parts.1, parts.2⟩
    · simp only [mergeStep, touches, ite_false]
      apply List.pairwise_cons.mpr
      constructor
      · intro interval member
        rcases List.mem_cons.mp member with same | inDone
        · subst interval
          omega
        · have earlier := parts.1 interval inDone
          have prior := before previous (by simp)
          omega
      · exact separated

theorem merge_step_first_le (reversed : List Interval)
    (next : Interval) (bound : Int)
    (old : ∀ interval ∈ reversed, interval.1 ≤ bound)
    (fresh : next.1 ≤ bound) :
    ∀ interval ∈ mergeStep reversed next, interval.1 ≤ bound := by
  intro interval member
  cases reversed with
  | nil =>
    have same : interval = next := by simpa [mergeStep] using member
    subst interval
    exact fresh
  | cons previous done =>
    by_cases touches : next.1 ≤ previous.2 + 1
    · simp only [mergeStep, touches, ite_true, List.mem_cons] at member
      rcases member with same | inDone
      · subst interval
        exact old previous (by simp)
      · exact old interval (List.mem_cons_of_mem _ inDone)
    · simp only [mergeStep, touches, ite_false, List.mem_cons] at member
      rcases member with same | same | inDone
      · subst interval
        exact fresh
      · subst interval
        exact old previous (by simp)
      · exact old interval (List.mem_cons_of_mem _ inDone)

theorem merge_fold_reverse_separated (pending reversed : List Interval)
    (ordered : pending.Pairwise (fun first second => first.1 ≤ second.1))
    (before : ∀ previous ∈ reversed, ∀ next ∈ pending, previous.1 ≤ next.1)
    (completed : ReverseSeparated reversed) :
    ReverseSeparated (pending.foldl mergeStep reversed) := by
  induction pending generalizing reversed with
  | nil => exact completed
  | cons next rest ih =>
    have parts := List.pairwise_cons.mp ordered
    have beforeNext : ∀ previous ∈ reversed, previous.1 ≤ next.1 := by
      intro previous member
      exact before previous member next (by simp)
    have beforeRest :
        ∀ previous ∈ mergeStep reversed next,
          ∀ later ∈ rest, previous.1 ≤ later.1 := by
      intro previous member later inRest
      exact merge_step_first_le reversed next later.1
        (fun interval inReversed =>
          before interval inReversed later (List.mem_cons_of_mem _ inRest))
        (parts.1 later inRest) previous member
    exact ih (mergeStep reversed next) parts.2 beforeRest
      (merge_step_reverse_separated reversed next completed beforeNext)

theorem mergeSorted_separated (intervals : List Interval)
    (ordered : intervals.Pairwise (fun first second => first.1 ≤ second.1)) :
    SignedSeparated (mergeSorted intervals) := by
  have reversed := merge_fold_reverse_separated intervals [] ordered
    (by intro previous member; cases member)
    (by simp [ReverseSeparated])
  change SignedSeparated ((intervals.foldl mergeStep []).reverse)
  simpa only [SignedSeparated, ReverseSeparated, List.pairwise_reverse] using reversed

theorem windowRefine_separated (intervals : List Interval)
    (multiplier modulus lower upper : Int) :
    SignedSeparated (windowRefine intervals multiplier modulus lower upper) := by
  exact mergeSorted_separated _ (sortIntervals_ordered _)

theorem refine_separated (intervals : List Interval)
    (multiplier modulus b : Int) :
    SignedSeparated (PaddingOracleHostMerge.refine intervals multiplier modulus b) := by
  exact mergeSorted_separated _ (sortIntervals_ordered _)

theorem adaptiveRefine_separated (intervals : List Interval)
    (multiplier modulus b : Int) :
    SignedSeparated (adaptiveRefine intervals multiplier modulus b) := by
  by_cases signed :
      signedProposalCount intervals (modulus - multiplier) modulus b <
        PaddingRefinementWork47.proposalCount intervals multiplier modulus b
  · rw [adaptiveRefine, ite_eq_left signed]
    exact windowRefine_separated _ _ _ _ _
  · rw [adaptiveRefine, ite_eq_right signed]
    exact refine_separated _ _ _ _

theorem adaptiveCanonicalRefine_separated (intervals : List Interval)
    (multiplier modulus b : Int) :
    SignedSeparated (adaptiveCanonicalRefine intervals multiplier modulus b) := by
  exact adaptiveRefine_separated intervals (multiplier % modulus) modulus b

theorem windowRefine_signed_domain (b multiplier modulus lower upper : Int)
    (intervals : List Interval)
    (domain : IntervalDomain b intervals) :
    SignedDomain (windowRefine intervals multiplier modulus lower upper) := by
  have refined := windowRefine_domain b multiplier modulus lower upper intervals domain
  intro interval member
  have bounds := refined interval member
  exact ⟨by omega, bounds.2.1⟩

theorem adaptiveCanonicalRefine_signed_domain (b multiplier modulus : Int)
    (intervals : List Interval) (domain : IntervalDomain b intervals) :
    SignedDomain (adaptiveCanonicalRefine intervals multiplier modulus b) := by
  have refined := adaptiveCanonicalRefine_domain b multiplier modulus intervals domain
  intro interval member
  have bounds := refined interval member
  exact ⟨by omega, bounds.2.1⟩

theorem interval_domain_signed (b : Int) (intervals : List Interval)
    (domain : IntervalDomain b intervals) : SignedDomain intervals := by
  intro interval member
  have bounds := domain interval member
  exact ⟨by omega, bounds.2.1⟩

/-- The full canonical residue window retains every candidate represented by
the interval list inside the source's modulus domain. -/
theorem full_window_hits_iff (b modulus : Int) (intervals : List Interval)
    (candidate : Nat) (positiveModulus : 0 < modulus)
    (threeB : 3 * b ≤ modulus) (domain : IntervalDomain b intervals) :
    candidate ∈ PaddingMultiWindowCount47.hitUnion 1 modulus.toNat 0
      (modulus.toNat - 1) (intervals.map signedToHalfOpen) ↔
        ContainsAny intervals (candidate : Int) := by
  rw [signed_list_hits_iff intervals candidate 1 modulus.toNat 0
    (modulus.toNat - 1) (interval_domain_signed b intervals domain)]
  constructor
  · exact fun result => result.1
  · intro inside
    obtain ⟨interval, member, contained⟩ := inside
    have bounds := domain interval member
    have modulusCast : (modulus.toNat : Int) = modulus :=
      Int.toNat_of_nonneg (le_of_lt positiveModulus)
    have candidateBelow : candidate < modulus.toNat := by
      unfold Contains at contained
      omega
    have residue : (candidate * 1) % modulus.toNat = candidate := by
      simpa using Nat.mod_eq_of_lt candidateBelow
    refine ⟨⟨interval, member, contained⟩, ?_, ?_⟩
    · omega
    · rw [residue]
      omega

def canonicalReadout (intervals : List Interval)
    (multiplier modulus b : Int) : Option Nat :=
  signedReadout (adaptiveCanonicalRefine intervals multiplier modulus b)
    1 modulus.toNat 0 (modulus.toNat - 1)

theorem canonical_readout_sound (intervals : List Interval)
    (multiplier modulus b : Int) (candidate : Nat)
    (positiveModulus : 0 < modulus)
    (domain : IntervalDomain b intervals)
    (returned : canonicalReadout intervals multiplier modulus b = some candidate) :
    ContainsAny (adaptiveCanonicalRefine intervals multiplier modulus b)
      (candidate : Int) ∧
      (PaddingMultiWindowCount47.hitUnion 1 modulus.toNat 0
        (modulus.toNat - 1)
        ((adaptiveCanonicalRefine intervals multiplier modulus b).map
          signedToHalfOpen)).card = 1 := by
  have positiveNat : 0 < modulus.toNat := by omega
  have upperBound : modulus.toNat - 1 < modulus.toNat := by omega
  have result := signed_readout_sound
    (adaptiveCanonicalRefine intervals multiplier modulus b)
    1 modulus.toNat 0 (modulus.toNat - 1) candidate positiveNat
    (by omega) upperBound
    (adaptiveCanonicalRefine_signed_domain b multiplier modulus intervals domain)
    (adaptiveCanonicalRefine_separated intervals multiplier modulus b) returned
  exact ⟨result.1, result.2.2.2⟩

theorem canonical_readout_complete (intervals : List Interval)
    (multiplier modulus b : Int)
    (positiveModulus : 0 < modulus)
    (domain : IntervalDomain b intervals)
    (one : (PaddingMultiWindowCount47.hitUnion 1 modulus.toNat 0
      (modulus.toNat - 1)
      ((adaptiveCanonicalRefine intervals multiplier modulus b).map
        signedToHalfOpen)).card = 1) :
    ∃ candidate,
      canonicalReadout intervals multiplier modulus b = some candidate ∧
        ContainsAny (adaptiveCanonicalRefine intervals multiplier modulus b)
          (candidate : Int) := by
  have positiveNat : 0 < modulus.toNat := by omega
  have upperBound : modulus.toNat - 1 < modulus.toNat := by omega
  obtain ⟨candidate, returned, _, inside⟩ := signed_readout_complete
    (adaptiveCanonicalRefine intervals multiplier modulus b)
    1 modulus.toNat 0 (modulus.toNat - 1) positiveNat
    (by omega) upperBound
    (adaptiveCanonicalRefine_signed_domain b multiplier modulus intervals domain)
    (adaptiveCanonicalRefine_separated intervals multiplier modulus b) one
  exact ⟨candidate, returned, inside⟩

theorem canonical_readout_unique (intervals : List Interval)
    (multiplier modulus b : Int) (message : Nat)
    (positiveModulus : 0 < modulus) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b intervals)
    (unique : ∀ candidate : Nat,
      ContainsAny (adaptiveCanonicalRefine intervals multiplier modulus b)
        (candidate : Int) ↔ candidate = message) :
    canonicalReadout intervals multiplier modulus b = some message := by
  have refinedDomain := adaptiveCanonicalRefine_domain b multiplier modulus
    intervals domain
  have singleton :
      PaddingMultiWindowCount47.hitUnion 1 modulus.toNat 0 (modulus.toNat - 1)
        ((adaptiveCanonicalRefine intervals multiplier modulus b).map
          signedToHalfOpen) = {message} := by
    apply Finset.ext
    intro candidate
    rw [Finset.mem_singleton]
    exact (full_window_hits_iff b modulus
      (adaptiveCanonicalRefine intervals multiplier modulus b) candidate
      positiveModulus threeB refinedDomain).trans (unique candidate)
  have one :
      (PaddingMultiWindowCount47.hitUnion 1 modulus.toNat 0
        (modulus.toNat - 1)
        ((adaptiveCanonicalRefine intervals multiplier modulus b).map
          signedToHalfOpen)).card = 1 := by
    rw [singleton]
    simp
  obtain ⟨candidate, returned, inside⟩ := canonical_readout_complete
    intervals multiplier modulus b positiveModulus domain one
  have same : candidate = message := (unique candidate).mp inside
  subst candidate
  exact returned

end Cryptopals.PaddingMergedSeparation47
