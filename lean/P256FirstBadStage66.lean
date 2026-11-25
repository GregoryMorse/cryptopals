import P256SignedFailureEvents
import FiniteAdaptiveFirstBad66

set_option autoImplicit false

namespace Cryptopals.P256FirstBadStage66

open P256SignedCandidateScan P256SignedFailureEvents
  P256SignedRecovery P256SignedRecoveryWord

/-- A source execution has at most one first bad stage, even though its
observations and later states can depend on every earlier stage. -/
theorem first_bad_index_unique {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator : Int) (word : List Int)
    (leftIndex rightIndex : Nat)
    (left : firstBadAt order budget source state known accumulator word leftIndex)
    (right : firstBadAt order budget source state known accumulator word rightIndex) :
    leftIndex = rightIndex := by
  induction word generalizing state known accumulator leftIndex rightIndex with
  | nil => exact False.elim left
  | cons actual rest ih =>
      cases leftIndex with
      | zero =>
          cases rightIndex with
          | zero => rfl
          | succ rightIndex => exact False.elim (left.2 right.2.1)
      | succ leftIndex =>
          cases rightIndex with
          | zero => exact False.elim (right.2 left.2.1)
          | succ rightIndex =>
              have same := ih
                (stageScan order budget source state known accumulator).state
                (known ++ [actual]) (extend accumulator actual)
                leftIndex rightIndex left.2.2 right.2.2
              exact congrArg Nat.succ same

variable {Ω S : Type*} [Fintype Ω]

noncomputable def stageEvent (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator : Int) (word : List Int)
    (index : Nat) : Finset Ω := by
  classical
  exact Finset.univ.filter fun sample =>
    firstBadAt order budget (source sample) (state sample)
      known accumulator word index

noncomputable def failureEvent (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator : Int) (word : List Int) : Finset Ω := by
  classical
  exact Finset.univ.filter fun sample =>
    ¬ GoodAlong order budget (source sample) (state sample)
      known accumulator word

/-- The actual source-specific first-bad events are pairwise disjoint. -/
theorem stage_events_disjoint (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator : Int) (word : List Int)
    (leftIndex rightIndex : Nat) (different : leftIndex ≠ rightIndex) :
    Disjoint (stageEvent order budget source state known accumulator word leftIndex)
      (stageEvent order budget source state known accumulator word rightIndex) := by
  classical
  apply Finset.disjoint_left.mpr
  intro sample left right
  have firstLeft := (Finset.mem_filter.mp left).2
  have firstRight := (Finset.mem_filter.mp right).2
  exact different (first_bad_index_unique order budget (source sample)
    (state sample) known accumulator word leftIndex rightIndex firstLeft firstRight)

/-- Source failure is exactly the union of its finite first-bad stages. -/
theorem failure_mem_iff_stage (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator : Int) (word : List Int)
    (sample : Ω) :
    sample ∈ failureEvent order budget source state known accumulator word ↔
      ∃ index < word.length,
        sample ∈ stageEvent order budget source state known accumulator word index := by
  classical
  simp only [failureEvent, stageEvent, Finset.mem_filter,
    Finset.mem_univ, true_and]
  exact bad_data_iff_first_bad_stage order budget (source sample)
    (state sample) known accumulator word

variable [DecidableEq Ω]

/-- In this source model the stage events are already first occurrences, so
the generic first-bad filter removes nothing. -/
theorem stage_event_first (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator : Int) (word : List Int)
    (index : Nat) :
    FiniteAdaptiveFirstBad66.firstBad
      (stageEvent order budget source state known accumulator word) index =
        stageEvent order budget source state known accumulator word index := by
  ext sample
  simp only [FiniteAdaptiveFirstBad66.firstBad, Finset.mem_inter,
    FiniteAdaptiveFirstBad66.surviving_mem_iff]
  constructor
  · exact And.right
  · intro atStage
    refine ⟨?_, atStage⟩
    intro previous earlier atPrevious
    have disjoint := stage_events_disjoint order budget source state known
      accumulator word previous index (Nat.ne_of_lt earlier)
    exact (Finset.disjoint_left.mp disjoint) atPrevious atStage

/-- The generic failed set is exactly the existing signed-recovery failure
event, including every first bad stage of the finite word. -/
theorem failure_event_eq_failed (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator : Int) (word : List Int) :
    failureEvent order budget source state known accumulator word =
      FiniteAdaptiveFirstBad66.failed
        (stageEvent order budget source state known accumulator word)
        word.length := by
  ext sample
  rw [failure_mem_iff_stage,
    FiniteAdaptiveFirstBad66.failed_mem_iff_first_bad]
  simp only [stage_event_first]

/-- The complete failure count is the exact sum of disjoint stage counts. -/
theorem failure_card_exact (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator : Int) (word : List Int) :
    (failureEvent order budget source state known accumulator word).card =
      ∑ index ∈ Finset.range word.length,
        (stageEvent order budget source state known accumulator word index).card := by
  rw [failure_event_eq_failed,
    FiniteAdaptiveFirstBad66.failed_card_exact]
  simp only [stage_event_first]

/-- Explicit stage allocations imply the full finite-source 128-bit bound
for the source-dependent signed-recovery failure event. -/
theorem failure_card_128 (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator : Int) (word : List Int)
    (allocation : Nat → Nat)
    (each : ∀ index < word.length,
      (stageEvent order budget source state known accumulator word index).card *
        2 ^ 256 ≤ allocation index * Fintype.card Ω)
    (total : (∑ index ∈ Finset.range word.length,
      allocation index) ≤ 2 ^ 128) :
    (failureEvent order budget source state known accumulator word).card *
      2 ^ 128 ≤ Fintype.card Ω := by
  rw [failure_event_eq_failed]
  apply FiniteAdaptiveFirstBad66.failed_card_128
    (stageEvent order budget source state known accumulator word)
    word.length allocation
  · intro index within
    rw [stage_event_first]
    exact each index within
  · exact total

/-- Any separately specified report contained in the source failure event
inherits the same joint bound. -/
theorem reported_error_128 (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator : Int) (word : List Int)
    (reported : Finset Ω)
    (covered : reported ⊆
      failureEvent order budget source state known accumulator word)
    (allocation : Nat → Nat)
    (each : ∀ index < word.length,
      (stageEvent order budget source state known accumulator word index).card *
        2 ^ 256 ≤ allocation index * Fintype.card Ω)
    (total : (∑ index ∈ Finset.range word.length,
      allocation index) ≤ 2 ^ 128) :
    reported.card * 2 ^ 128 ≤ Fintype.card Ω := by
  exact (Nat.mul_le_mul_right _ (Finset.card_le_card covered)).trans
    (failure_card_128 order budget source state known accumulator word
      allocation each total)

end Cryptopals.P256FirstBadStage66
