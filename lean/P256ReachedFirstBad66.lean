import P256ActiveBadScan66
import P256FirstBadStage66

set_option autoImplicit false
set_option maxRecDepth 10000

namespace Cryptopals.P256ReachedFirstBad66

open P256SignedCandidateScan P256SignedRecovery P256SignedRecoveryWord
  P256SignedFailureEvents P256FiniteBadScan66 P256FirstBadStage66
  P256ActiveBadScan66

variable {Ω S : Type*} [Fintype Ω] [DecidableEq Ω]

private def advanceState (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator : Int) : Ω → S :=
  fun sample =>
    (stageScan order budget (source sample) (state sample)
      known accumulator).state

private noncomputable def nextActive (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator actual : Int)
    (rest : List Int) (active : Finset Ω) : Finset Ω := by
  classical
  exact active.filter fun sample =>
    LocalGood order budget (source sample) (state sample)
      known accumulator actual rest

/-- Reached first-bad events carry the active source set through the actual
word-stage state transitions. An early-ready prefix has no later event. -/
noncomputable def reachedFirstBad (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) :
    (state : Ω → S) → (known : List Int) → (accumulator : Int) →
      (word : List Int) → (active : Finset Ω) → Nat → Finset Ω
  | _, _, _, [], _, _ => ∅
  | state, known, accumulator, actual :: rest, active, 0 =>
      if ready order known accumulator (actual :: rest) then ∅ else
        active ∩ localBadEvent order budget source state known
          accumulator actual rest
  | state, known, accumulator, actual :: rest, active, index + 1 =>
      if ready order known accumulator (actual :: rest) then ∅ else
        reachedFirstBad order budget source
          (advanceState order budget source state known accumulator)
          (known ++ [actual]) (extend accumulator actual) rest
          (nextActive order budget source state known accumulator actual
            rest active) index

/-- A source is in the reached event exactly when it was active at entry
and the existing controller identifies this index as its first bad stage. -/
theorem reached_mem_iff_first_bad (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator : Int)
    (word : List Int) (active : Finset Ω) (index : Nat) (sample : Ω) :
    sample ∈ reachedFirstBad order budget source state known
      accumulator word active index ↔
      sample ∈ active ∧
        firstBadAt order budget (source sample) (state sample)
          known accumulator word index := by
  induction word generalizing state known accumulator active index with
  | nil => simp [reachedFirstBad, firstBadAt]
  | cons actual rest ih =>
      cases index with
      | zero =>
          by_cases readyNow : ready order known accumulator
              (actual :: rest) = true
          · simp [reachedFirstBad, firstBadAt, readyNow]
          · simp [reachedFirstBad, firstBadAt, readyNow,
              localBadEvent]
      | succ index =>
          by_cases readyNow : ready order known accumulator
              (actual :: rest) = true
          · simp [reachedFirstBad, firstBadAt, readyNow]
          · have tail := ih
              (advanceState order budget source state known accumulator)
              (known ++ [actual]) (extend accumulator actual)
              (nextActive order budget source state known accumulator actual
                rest active) index
            simpa [reachedFirstBad, firstBadAt, readyNow,
              nextActive, advanceState, and_assoc] using tail

/-- Starting from all sources, the reached event is exactly the existing
source-specific first-bad event. -/
theorem reached_univ_eq_stage (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator : Int)
    (word : List Int) (index : Nat) :
    reachedFirstBad order budget source state known accumulator word
      Finset.univ index =
        stageEvent order budget source state known accumulator word index := by
  ext sample
  rw [reached_mem_iff_first_bad]
  simp only [stageEvent, Finset.mem_filter, Finset.mem_univ, true_and]

/-- A conditional allocation follows the actual reached active source set.
When the finite controller is already ready, no later allocation is needed. -/
noncomputable def ActiveLocalBound (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) :
    (state : Ω → S) → (known : List Int) → (accumulator : Int) →
      (word : List Int) → (active : Finset Ω) →
      (allocation : Nat → Nat) → Prop
  | _, _, _, [], _, _ => True
  | state, known, accumulator, actual :: rest, active, allocation =>
      if ready order known accumulator (actual :: rest) then True else
        (active ∩ localBadEvent order budget source state known accumulator
          actual rest).card * 2 ^ 256 ≤
            allocation 0 * Fintype.card Ω ∧
          ActiveLocalBound order budget source
            (advanceState order budget source state known accumulator)
            (known ++ [actual]) (extend accumulator actual) rest
            (nextActive order budget source state known accumulator actual
              rest active) (fun index => allocation (index + 1))

/-- Every reached first-bad stage obeys the corresponding recursive active
allocation, including after earlier source-dependent state transitions. -/
theorem reached_card_bound (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator : Int)
    (word : List Int) (active : Finset Ω) (allocation : Nat → Nat)
    (law : ActiveLocalBound order budget source state known accumulator
      word active allocation)
    (index : Nat) (within : index < word.length) :
    (reachedFirstBad order budget source state known accumulator word
      active index).card * 2 ^ 256 ≤
        allocation index * Fintype.card Ω := by
  induction word generalizing state known accumulator active allocation index with
  | nil => simp at within
  | cons actual rest ih =>
      by_cases readyNow : ready order known accumulator
          (actual :: rest) = true
      · cases index <;> simp [reachedFirstBad, readyNow]
      · have pair :
            (active ∩ localBadEvent order budget source state known
              accumulator actual rest).card * 2 ^ 256 ≤
                allocation 0 * Fintype.card Ω ∧
              ActiveLocalBound order budget source
                (advanceState order budget source state known accumulator)
                (known ++ [actual]) (extend accumulator actual) rest
                (nextActive order budget source state known accumulator actual
                  rest active) (fun nextIndex => allocation (nextIndex + 1)) := by
          simpa [ActiveLocalBound, readyNow] using law
        cases index with
        | zero =>
            simpa [reachedFirstBad, readyNow] using pair.1
        | succ index =>
            have tailWithin : index < rest.length := by
              simpa only [List.length_cons, Nat.succ_lt_succ_iff] using within
            have tailBound := ih
              (advanceState order budget source state known accumulator)
              (known ++ [actual]) (extend accumulator actual)
              (nextActive order budget source state known accumulator actual
                rest active) (fun nextIndex => allocation (nextIndex + 1))
              pair.2 index tailWithin
            simpa [reachedFirstBad, readyNow] using tailBound

/-- The recursive active law supplies exactly the per-stage allocations
required by the existing source-specific first-bad theorem. -/
theorem stage_event_card_bound (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator : Int)
    (word : List Int) (allocation : Nat → Nat)
    (law : ActiveLocalBound order budget source state known accumulator
      word Finset.univ allocation)
    (index : Nat) (within : index < word.length) :
    (stageEvent order budget source state known accumulator word index).card *
      2 ^ 256 ≤ allocation index * Fintype.card Ω := by
  rw [← reached_univ_eq_stage order budget source state known accumulator
    word index]
  exact reached_card_bound order budget source state known accumulator
    word Finset.univ allocation law index within

/-- The whole signed-word failure probability is at most `2^-128` under an
explicit recursive law on reached source sets and the finite total budget. -/
theorem word_failure_128 (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator : Int)
    (word : List Int) (allocation : Nat → Nat)
    (law : ActiveLocalBound order budget source state known accumulator
      word Finset.univ allocation)
    (total : (∑ index ∈ Finset.range word.length, allocation index) ≤
      2 ^ 128) :
    (failureEvent order budget source state known accumulator word).card *
      2 ^ 128 ≤ Fintype.card Ω := by
  exact P256FirstBadStage66.failure_card_128 order budget source state
    known accumulator word allocation
    (stage_event_card_bound order budget source state known accumulator
      word allocation law) total

/-- Once the controller is ready, every later first-bad event is empty and
the recursive conditional law needs no further allocation. -/
theorem active_law_ready_step (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator actual : Int)
    (rest : List Int) (active : Finset Ω) (allocation : Nat → Nat)
    (readyNow : ready order known accumulator (actual :: rest) = true) :
    ActiveLocalBound order budget source state known accumulator
      (actual :: rest) active allocation := by
  simp [ActiveLocalBound, readyNow]

/-- At a nonfinal stage, finite joint call/rival source counts and a stage
allocation construct the next recursive active-law obligation. -/
theorem active_law_nonfinal_step (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator actual : Int)
    (rest : List Int) (active : Finset Ω) (allocation : Nat → Nat)
    (nonfinal : rest ≠ [])
    (notReady : ready order known accumulator (actual :: rest) = false)
    (included : actual ∈ stageCandidates order known accumulator)
    (callAllocation : Nat → Nat)
    (rivalAllocation : Fin (stageCandidates order known accumulator).length → Nat)
    (eachCall : ∀ index < budget,
      (active ∩ rejectEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual index).card *
          2 ^ 256 ≤ callAllocation index * Fintype.card Ω)
    (eachRival : ∀ slot : Fin (stageCandidates order known accumulator).length,
      (active ∩ rivalEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual budget slot).card *
          2 ^ 256 ≤ rivalAllocation slot * Fintype.card Ω)
    (fits : (∑ index ∈ Finset.range budget, callAllocation index) +
      (∑ slot : Fin (stageCandidates order known accumulator).length,
        rivalAllocation slot) ≤ allocation 0)
    (tailLaw : ActiveLocalBound order budget source
      (advanceState order budget source state known accumulator)
      (known ++ [actual]) (extend accumulator actual) rest
      (nextActive order budget source state known accumulator actual rest active)
      (fun index => allocation (index + 1))) :
    ActiveLocalBound order budget source state known accumulator
      (actual :: rest) active allocation := by
  have head := active_nonfinal_local_bad_count active order budget source
    state known accumulator actual rest nonfinal included
    callAllocation rivalAllocation eachCall eachRival
  have headBound := head.trans
    (Nat.mul_le_mul_right (Fintype.card Ω) fits)
  simpa [ActiveLocalBound, notReady] using
    (And.intro headBound tailLaw)

/-- At the final stage, only reached true-label rejection counts are charged
to the stage allocation. -/
theorem active_law_final_step (order budget : Nat)
    (source : Ω → S → List Int → Observation × S)
    (state : Ω → S) (known : List Int) (accumulator actual : Int)
    (active : Finset Ω) (allocation : Nat → Nat)
    (notReady : ready order known accumulator [actual] = false)
    (included : actual ∈ stageCandidates order known accumulator)
    (callAllocation : Nat → Nat)
    (eachCall : ∀ index < budget,
      (active ∩ rejectEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual index).card *
          2 ^ 256 ≤ callAllocation index * Fintype.card Ω)
    (fits : (∑ index ∈ Finset.range budget, callAllocation index) ≤
      allocation 0) :
    ActiveLocalBound order budget source state known accumulator
      [actual] active allocation := by
  have head := active_final_local_bad_count active order budget source
    state known accumulator actual included callAllocation eachCall
  have headBound := head.trans
    (Nat.mul_le_mul_right (Fintype.card Ω) fits)
  simpa [ActiveLocalBound, notReady] using headBound

end Cryptopals.P256ReachedFirstBad66
