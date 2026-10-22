import Rsa39KeyController

/-!
Chronological numbering of the *potential* entropy calls in Challenge 39.
The probability audit's `callIndex` numbers all candidate calls before all
`FromPrimes` rechecks. That numbering is injective but cannot serve as a
monotone execution clock: a failed recheck begins the next pair round.
Here the rechecks are placed after the two searches of their own round.
-/

namespace Cryptopals.Rsa39ExecutionOrder

open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39KeyController

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def primeSpan : Nat := 2^17 * 81
def roundSpan : Nat := 2 * primeSpan + 160

def chronologicalRank : CallSlot → Nat
  | .inl position =>
      position.1.val * roundSpan + position.2.1.val * primeSpan +
        position.2.2.1.val * 81 + position.2.2.2.val
  | .inr position =>
      position.1.val * roundSpan + 2 * primeSpan +
        position.2.1.val * 80 + position.2.2.val

theorem chronologicalRank_lt (slot : CallSlot) :
    chronologicalRank slot < 2^34 := by
  cases slot with
  | inl position =>
      obtain ⟨round, side, candidate, call⟩ := position
      have hr := round.isLt
      have hs := side.isLt
      have hc := candidate.isLt
      have hk := call.isLt
      simp only [chronologicalRank, primeSpan, roundSpan]
      omega
  | inr position =>
      obtain ⟨round, side, call⟩ := position
      have hr := round.isLt
      have hs := side.isLt
      have hk := call.isLt
      simp only [chronologicalRank, primeSpan, roundSpan]
      omega

def chronologicalIndex (slot : CallSlot) : Fin (2^34) :=
  ⟨chronologicalRank slot, chronologicalRank_lt slot⟩

/-- Within a round, every candidate call precedes every recheck. -/
theorem candidate_before_recheck (round : RoundIndex)
    (side : SideIndex) (candidate : CandidateIndex)
    (candidateCall : CandidateCall) (recheckSide : SideIndex)
    (recheckCall : RecheckCall) :
    chronologicalRank (.inl (round, side, candidate, candidateCall)) <
      chronologicalRank (.inr (round, recheckSide, recheckCall)) := by
  have hs := side.isLt
  have hc := candidate.isLt
  have hk := candidateCall.isLt
  simp only [chronologicalRank, primeSpan, roundSpan]
  omega

/-- Even the last possible first-factor witness precedes the second
factor's first candidate draw in the same pair round. -/
theorem first_search_before_second (round : RoundIndex)
    (candidate : CandidateIndex) (call : CandidateCall)
    (secondCandidate : CandidateIndex) (secondCall : CandidateCall) :
    chronologicalRank (.inl (round, ⟨0, by decide⟩,
      candidate, call)) <
      chronologicalRank (.inl (round, ⟨1, by decide⟩,
        secondCandidate, secondCall)) := by
  have hc := candidate.isLt
  have hk := call.isLt
  simp only [chronologicalRank, primeSpan, roundSpan]
  omega

theorem first_recheck_before_second (round : RoundIndex)
    (call : RecheckCall) (secondCall : RecheckCall) :
    chronologicalRank (.inr (round, ⟨0, by decide⟩, call)) <
      chronologicalRank (.inr (round, ⟨1, by decide⟩, secondCall)) := by
  have hk := call.isLt
  simp only [chronologicalRank, primeSpan, roundSpan]
  omega

theorem candidate_call_advance (round : RoundIndex) (side : SideIndex)
    (candidate : CandidateIndex) (first second : CandidateCall)
    (hStep : first.val < second.val) :
    chronologicalRank (.inl (round, side, candidate, first)) <
      chronologicalRank (.inl (round, side, candidate, second)) := by
  simp only [chronologicalRank]
  omega

theorem candidate_trial_advance (round : RoundIndex) (side : SideIndex)
    (first second : CandidateIndex)
    (oldCall newCall : CandidateCall)
    (hTrial : first.val < second.val) :
    chronologicalRank (.inl (round, side, first, oldCall)) <
      chronologicalRank (.inl (round, side, second, newCall)) := by
  have hOld := oldCall.isLt
  have hNew := newCall.isLt
  simp only [chronologicalRank]
  omega

theorem recheck_call_advance (round : RoundIndex) (side : SideIndex)
    (first second : RecheckCall) (hStep : first.val < second.val) :
    chronologicalRank (.inr (round, side, first)) <
      chronologicalRank (.inr (round, side, second)) := by
  simp only [chronologicalRank]
  omega

def primeLiveRank : PrimePhase → Nat
  | .candidate trial => trial * 81
  | .witness trial _ passed => trial * 81 + passed + 1
  | .found _ => 0
  | .aborted => 0

theorem primeLiveRank_eq_call (phase : PrimePhase) (call : PrimeCall)
    (hCall : primeCallOfPhase phase = some call) :
    primeLiveRank phase = call.1.val * 81 + call.2.1.val := by
  cases phase with
  | candidate trial =>
      simp only [primeCallOfPhase] at hCall
      split_ifs at hCall
      cases hCall
      simp [primeLiveRank]
  | witness trial word passed =>
      simp only [primeCallOfPhase] at hCall
      split_ifs at hCall
      cases hCall
      simp only [primeLiveRank]
      omega
  | found word => simp [primeCallOfPhase] at hCall
  | aborted => simp [primeCallOfPhase] at hCall

/-- The source's candidate/witness controller consumes live calls in
strict order, including the failed-screen and failed-witness branches. -/
theorem primePhaseStep_live_rank
    (passes : Nat → Nat → Bool) (phase : PrimePhase)
    (result : Option Nat) (before after : PrimeCall)
    (hBefore : primeCallOfPhase phase = some before)
    (hAfter : primeCallOfPhase (primePhaseStep passes phase result) =
      some after) :
    primeLiveRank phase < primeLiveRank (primePhaseStep passes phase result) := by
  cases phase with
  | candidate trial =>
      cases result with
      | none => simp [primePhaseStep, primeCallOfPhase] at hAfter
      | some word =>
          by_cases hScreen :
              Cryptopals.Rsa39CandidateController.candidateScreen
                (Cryptopals.Rsa39CandidateController.candidateWord word) = true
          · simp [primePhaseStep, hScreen, primeLiveRank]
          · simp [primePhaseStep, hScreen, primeLiveRank]
  | witness trial word passed =>
      have hPassed : passed < 80 := by
        simp only [primeCallOfPhase] at hBefore
        split_ifs at hBefore with hTrial hWitness
        exact hWitness
      cases result with
      | none => simp [primePhaseStep, primeCallOfPhase] at hAfter
      | some value =>
          by_cases hAccept :
              Cryptopals.Rsa39CandidateController.witnessAccepted passes
                (Cryptopals.Rsa39CandidateController.candidateWord word)
                (some value) = true
          · by_cases hDone : passed + 1 = 80
            · simp [primePhaseStep, hAccept, hDone,
                primeCallOfPhase] at hAfter
            · simp [primePhaseStep, hAccept, hDone, primeLiveRank]
          · simp [primePhaseStep, hAccept, primeLiveRank]
            omega
  | found word => simp [primeCallOfPhase] at hBefore
  | aborted => simp [primeCallOfPhase] at hBefore

def keyLiveRank : KeyPhase → Nat
  | .first round prime => round * roundSpan + primeLiveRank prime
  | .second round _ prime =>
      round * roundSpan + primeSpan + primeLiveRank prime
  | .recheckFirst round _ _ used =>
      round * roundSpan + 2 * primeSpan + used
  | .recheckSecond round _ _ used =>
      round * roundSpan + 2 * primeSpan + 80 + used
  | .found _ _ => 0
  | .aborted => 0

theorem primeLiveRank_lt_span (phase : PrimePhase) (call : PrimeCall)
    (hCall : primeCallOfPhase phase = some call) :
    primeLiveRank phase < primeSpan := by
  rw [primeLiveRank_eq_call phase call hCall]
  have hc := call.1.isLt
  have hk := call.2.1.isLt
  simp only [primeSpan]
  omega

theorem first_has_prime_call (round : Nat) (prime : PrimePhase)
    (call : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hCall : callOfKeyPhase (.first round prime) = some call) :
    ∃ inner : PrimeCall, primeCallOfPhase prime = some inner := by
  simp only [callOfKeyPhase] at hCall
  split_ifs at hCall
  cases hPrime : primeCallOfPhase prime with
  | none => simp [hPrime] at hCall
  | some inner => exact ⟨inner, rfl⟩

theorem second_has_prime_call (round firstWord : Nat)
    (prime : PrimePhase)
    (call : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hCall : callOfKeyPhase (.second round firstWord prime) =
      some call) :
    ∃ inner : PrimeCall, primeCallOfPhase prime = some inner := by
  simp only [callOfKeyPhase] at hCall
  split_ifs at hCall
  cases hPrime : primeCallOfPhase prime with
  | none => simp [hPrime] at hCall
  | some inner => exact ⟨inner, rfl⟩

/-- The live phase's arithmetic clock is precisely the chronological
rank of its tagged potential entropy call. -/
theorem keyLiveRank_eq_call (phase : KeyPhase)
    (slot : CallSlot) (spec : Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hCall : callOfKeyPhase phase = some (slot, spec)) :
    keyLiveRank phase = chronologicalRank slot := by
  cases phase with
  | first round prime =>
      simp only [callOfKeyPhase] at hCall
      split_ifs at hCall
      cases hPrime : primeCallOfPhase prime with
      | none => simp [hPrime] at hCall
      | some call =>
          simp only [hPrime, Option.map_some, Option.some.injEq] at hCall
          have hRank := primeLiveRank_eq_call prime call hPrime
          cases hCall
          simp only [keyLiveRank, chronologicalRank]
          omega
  | second round firstWord prime =>
      simp only [callOfKeyPhase] at hCall
      split_ifs at hCall
      cases hPrime : primeCallOfPhase prime with
      | none => simp [hPrime] at hCall
      | some call =>
          simp only [hPrime, Option.map_some, Option.some.injEq] at hCall
          have hRank := primeLiveRank_eq_call prime call hPrime
          cases hCall
          simp only [keyLiveRank, chronologicalRank]
          omega
  | recheckFirst round firstWord secondWord used =>
      simp only [callOfKeyPhase] at hCall
      split_ifs at hCall
      cases hCall
      simp only [keyLiveRank, chronologicalRank]
      omega
  | recheckSecond round firstWord secondWord used =>
      simp only [callOfKeyPhase] at hCall
      split_ifs at hCall
      cases hCall
      simp only [keyLiveRank, chronologicalRank]
  | found firstWord secondWord => simp [callOfKeyPhase] at hCall
  | aborted => simp [callOfKeyPhase] at hCall

theorem first_step_live_rank
    (passes : Nat → Nat → Bool) (round : Nat) (prime : PrimePhase)
    (result : Option Nat)
    (before after : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hBefore : callOfKeyPhase (.first round prime) = some before)
    (hAfter : callOfKeyPhase
      (keyPhaseStep passes (.first round prime) result) = some after) :
    keyLiveRank (.first round prime) <
      keyLiveRank (keyPhaseStep passes (.first round prime) result) := by
  obtain ⟨oldCall, hOldCall⟩ :=
    first_has_prime_call round prime before hBefore
  cases hStep : primePhaseStep passes prime result with
  | candidate trial =>
      have hNext : callOfKeyPhase (.first round (.candidate trial)) =
          some after := by
        simpa only [keyPhaseStep, hStep] using hAfter
      obtain ⟨newCall, hNewCall⟩ :=
        first_has_prime_call round (.candidate trial) after hNext
      have hAdvance := primePhaseStep_live_rank passes prime result
        oldCall newCall hOldCall (by simpa only [hStep] using hNewCall)
      simpa only [keyPhaseStep, hStep, keyLiveRank] using
        Nat.add_lt_add_left hAdvance (round * roundSpan)
  | witness trial word passed =>
      have hNext : callOfKeyPhase
          (.first round (.witness trial word passed)) = some after := by
        simpa only [keyPhaseStep, hStep] using hAfter
      obtain ⟨newCall, hNewCall⟩ :=
        first_has_prime_call round (.witness trial word passed) after hNext
      have hAdvance := primePhaseStep_live_rank passes prime result
        oldCall newCall hOldCall (by simpa only [hStep] using hNewCall)
      simpa only [keyPhaseStep, hStep, keyLiveRank] using
        Nat.add_lt_add_left hAdvance (round * roundSpan)
  | found word =>
      have hBound := primeLiveRank_lt_span prime oldCall hOldCall
      simp only [keyPhaseStep, hStep, keyLiveRank]
      have hZero : primeLiveRank (.candidate 0) = 0 := rfl
      rw [hZero]
      omega
  | aborted =>
      simp [keyPhaseStep, hStep, callOfKeyPhase] at hAfter

theorem second_step_live_rank
    (passes : Nat → Nat → Bool) (round firstWord : Nat)
    (prime : PrimePhase) (result : Option Nat)
    (before after : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hBefore : callOfKeyPhase (.second round firstWord prime) =
      some before)
    (hAfter : callOfKeyPhase
      (keyPhaseStep passes (.second round firstWord prime) result) =
        some after) :
    keyLiveRank (.second round firstWord prime) <
      keyLiveRank (keyPhaseStep passes
        (.second round firstWord prime) result) := by
  obtain ⟨oldCall, hOldCall⟩ :=
    second_has_prime_call round firstWord prime before hBefore
  cases hStep : primePhaseStep passes prime result with
  | candidate trial =>
      have hNext : callOfKeyPhase
          (.second round firstWord (.candidate trial)) = some after := by
        simpa only [keyPhaseStep, hStep] using hAfter
      obtain ⟨newCall, hNewCall⟩ := second_has_prime_call
        round firstWord (.candidate trial) after hNext
      have hAdvance := primePhaseStep_live_rank passes prime result
        oldCall newCall hOldCall (by simpa only [hStep] using hNewCall)
      simpa only [keyPhaseStep, hStep, keyLiveRank] using
        Nat.add_lt_add_left hAdvance (round * roundSpan + primeSpan)
  | witness trial word passed =>
      have hNext : callOfKeyPhase
          (.second round firstWord (.witness trial word passed)) =
            some after := by
        simpa only [keyPhaseStep, hStep] using hAfter
      obtain ⟨newCall, hNewCall⟩ := second_has_prime_call
        round firstWord (.witness trial word passed) after hNext
      have hAdvance := primePhaseStep_live_rank passes prime result
        oldCall newCall hOldCall (by simpa only [hStep] using hNewCall)
      simpa only [keyPhaseStep, hStep, keyLiveRank,
        Nat.add_assoc] using
        Nat.add_lt_add_left hAdvance (round * roundSpan + primeSpan)
  | found secondWord =>
      have hBound := primeLiveRank_lt_span prime oldCall hOldCall
      by_cases hReady : pairReady firstWord secondWord = true
      · simp only [keyPhaseStep, hStep, hReady, ite_true,
          keyLiveRank]
        simp only [primeSpan] at hBound ⊢
        omega
      · simp only [keyPhaseStep, hStep]
        rw [ite_eq_right hReady]
        simp only [keyLiveRank]
        have hZero : primeLiveRank (.candidate 0) = 0 := rfl
        rw [hZero]
        simp only [roundSpan, primeSpan] at hBound ⊢
        omega
  | aborted =>
      simp [keyPhaseStep, hStep, callOfKeyPhase] at hAfter

/-- A successful first-factor recheck either advances its witness ordinal
or enters the second-factor recheck block. Every failure terminates. -/
theorem recheckFirst_step_live_rank
    (passes : Nat → Nat → Bool)
    (round firstWord secondWord used : Nat) (result : Option Nat)
    (before after : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hBefore : callOfKeyPhase
      (.recheckFirst round firstWord secondWord used) = some before)
    (hAfter : callOfKeyPhase
      (keyPhaseStep passes
        (.recheckFirst round firstWord secondWord used) result) =
        some after) :
    keyLiveRank (.recheckFirst round firstWord secondWord used) <
      keyLiveRank (keyPhaseStep passes
        (.recheckFirst round firstWord secondWord used) result) := by
  have hUsed : used < 80 := by
    simp only [callOfKeyPhase] at hBefore
    split_ifs at hBefore with hRound hUsed
    exact hUsed
  cases result with
  | none => simp [keyPhaseStep, callOfKeyPhase] at hAfter
  | some sample =>
      by_cases hPass : passes (Cryptopals.Rsa39CandidateController.candidateWord
          firstWord) (2 + sample) = true
      · by_cases hDone : used + 1 = 80
        · simp only [keyPhaseStep, hPass, hDone, ite_true,
            keyLiveRank]
          omega
        · simp only [keyPhaseStep, hPass, hDone, ite_true,
            ite_false, keyLiveRank]
          omega
      · simp [keyPhaseStep, hPass, callOfKeyPhase] at hAfter

/-- A successful second-factor recheck advances its witness ordinal;
the last witness exits to `found`, which has no next entropy call. -/
theorem recheckSecond_step_live_rank
    (passes : Nat → Nat → Bool)
    (round firstWord secondWord used : Nat) (result : Option Nat)
    (before after : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (_hBefore : callOfKeyPhase
      (.recheckSecond round firstWord secondWord used) = some before)
    (hAfter : callOfKeyPhase
      (keyPhaseStep passes
        (.recheckSecond round firstWord secondWord used) result) =
        some after) :
    keyLiveRank (.recheckSecond round firstWord secondWord used) <
      keyLiveRank (keyPhaseStep passes
        (.recheckSecond round firstWord secondWord used) result) := by
  cases result with
  | none => simp [keyPhaseStep, callOfKeyPhase] at hAfter
  | some sample =>
      by_cases hPass : passes (Cryptopals.Rsa39CandidateController.candidateWord
          secondWord) (2 + sample) = true
      · by_cases hDone : used + 1 = 80
        · simp [keyPhaseStep, hPass, hDone, callOfKeyPhase] at hAfter
        · simp only [keyPhaseStep, hPass, hDone, ite_true,
            ite_false, keyLiveRank]
          omega
      · simp [keyPhaseStep, hPass, callOfKeyPhase] at hAfter

/-- Every pair of consecutive *live* entropy calls has a strictly
increasing chronological rank. Terminal phases have no successor call. -/
theorem keyPhaseStep_live_rank
    (passes : Nat → Nat → Bool) (phase : KeyPhase)
    (result : Option Nat)
    (before after : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hBefore : callOfKeyPhase phase = some before)
    (hAfter : callOfKeyPhase (keyPhaseStep passes phase result) =
      some after) :
    keyLiveRank phase < keyLiveRank (keyPhaseStep passes phase result) := by
  cases phase with
  | first round prime =>
      exact first_step_live_rank passes round prime result
        before after hBefore hAfter
  | second round firstWord prime =>
      exact second_step_live_rank passes round firstWord prime result
        before after hBefore hAfter
  | recheckFirst round firstWord secondWord used =>
      exact recheckFirst_step_live_rank passes
        round firstWord secondWord used result
        before after hBefore hAfter
  | recheckSecond round firstWord secondWord used =>
      exact recheckSecond_step_live_rank passes
        round firstWord secondWord used result
        before after hBefore hAfter
  | found firstWord secondWord => simp [callOfKeyPhase] at hBefore
  | aborted => simp [callOfKeyPhase] at hBefore

theorem keyPhaseStep_chronologicalRank
    (passes : Nat → Nat → Bool) (phase : KeyPhase)
    (result : Option Nat)
    (before after : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hBefore : callOfKeyPhase phase = some before)
    (hAfter : callOfKeyPhase (keyPhaseStep passes phase result) =
      some after) :
    chronologicalRank before.1 < chronologicalRank after.1 := by
  rw [← keyLiveRank_eq_call phase before.1 before.2 hBefore,
    ← keyLiveRank_eq_call (keyPhaseStep passes phase result)
      after.1 after.2 hAfter]
  exact keyPhaseStep_live_rank passes phase result
    before after hBefore hAfter

theorem keyPhaseAt_append (passes : Nat → Nat → Bool)
    (answers : List (Option Nat)) (result : Option Nat) :
    keyPhaseAt passes (answers ++ [result]) =
      keyPhaseStep passes (keyPhaseAt passes answers) result := by
  simp [keyPhaseAt, List.foldl_append]

theorem tagKey_after_append_rank (passes : Nat → Nat → Bool)
    (answers : List (Option Nat)) (result : Option Nat)
    (before after : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hBefore : callOfKeyPhase (keyPhaseAt passes answers) =
      some before)
    (hAfter : callOfKeyPhase
      (keyPhaseAt passes (answers ++ [result])) = some after) :
    chronologicalRank before.1 < chronologicalRank after.1 := by
  rw [keyPhaseAt_append] at hAfter
  exact keyPhaseStep_chronologicalRank passes
    (keyPhaseAt passes answers) result before after hBefore hAfter

theorem tagKey_advance_rank
    (passes : Nat → Nat → Bool) (bytes : Nat → Fin 256)
    (state : Cryptopals.Rsa39AdaptiveCursorTrace.RunState)
    (before after : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hBefore : tagKey passes state = some before)
    (hAfter : tagKey passes
      (Cryptopals.Rsa39AdaptiveCursorTrace.advance
        (chooseKey passes) bytes state) = some after) :
    chronologicalRank before.1 < chronologicalRank after.1 := by
  have hChoose : chooseKey passes state = some before.2 := by
    simp only [chooseKey, hBefore, Option.map_some]
  simp only [tagKey] at hBefore hAfter
  simp only [Cryptopals.Rsa39AdaptiveCursorTrace.advance,
    hChoose] at hAfter
  exact tagKey_after_append_rank passes state.answers
    (Cryptopals.Rsa39SourceCursor.sampleLoop
      before.2.bound before.2.width bytes 256 state.cursor).1
    before after hBefore hAfter

theorem advance_no_key_call
    (passes : Nat → Nat → Bool) (bytes : Nat → Fin 256)
    (state : Cryptopals.Rsa39AdaptiveCursorTrace.RunState)
    (hNone : tagKey passes state = none) :
    Cryptopals.Rsa39AdaptiveCursorTrace.advance
      (chooseKey passes) bytes state = state := by
  have hChoose : chooseKey passes state = none := by
    simp only [chooseKey, hNone, Option.map_none]
  simp only [Cryptopals.Rsa39AdaptiveCursorTrace.advance, hChoose]

/-- Once the key controller has no next call, later clock ticks leave
the entire run state unchanged. -/
theorem stateAt_no_key_call
    (passes : Nat → Nat → Bool) (bytes : Nat → Fin 256)
    (state : Cryptopals.Rsa39AdaptiveCursorTrace.RunState)
    (steps : Nat) (hNone : tagKey passes state = none) :
    Cryptopals.Rsa39AdaptiveCursorTrace.stateAt
      (chooseKey passes) bytes steps state = state := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      simp only [Cryptopals.Rsa39AdaptiveCursorTrace.stateAt, ih]
      exact advance_no_key_call passes bytes state hNone

/-- At live step `steps`, the chronological rank is at least the number
of previously executed sampler calls. Thus no call can occur at or after
the `2^34`-th step, even if the controller is ticked indefinitely. -/
theorem stateAt_live_rank_ge_steps
    (passes : Nat → Nat → Bool) (bytes : Nat → Fin 256)
    (start : Cryptopals.Rsa39AdaptiveCursorTrace.RunState)
    (steps : Nat)
    (call : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hCall : tagKey passes
      (Cryptopals.Rsa39AdaptiveCursorTrace.stateAt
        (chooseKey passes) bytes steps start) = some call) :
    steps ≤ chronologicalRank call.1 := by
  induction steps generalizing call with
  | zero => exact Nat.zero_le _
  | succ steps ih =>
      let prior := Cryptopals.Rsa39AdaptiveCursorTrace.stateAt
        (chooseKey passes) bytes steps start
      have hNext : tagKey passes
          (Cryptopals.Rsa39AdaptiveCursorTrace.advance
            (chooseKey passes) bytes prior) = some call := by
        simpa only [prior,
          Cryptopals.Rsa39AdaptiveCursorTrace.stateAt] using hCall
      cases hPrior : tagKey passes prior with
      | none =>
          have hStable := advance_no_key_call passes bytes prior hPrior
          rw [hStable, hPrior] at hNext
          cases hNext
      | some previous =>
          have hLower := ih previous hPrior
          have hStrict := tagKey_advance_rank passes bytes prior
            previous call hPrior hNext
          omega

theorem no_key_call_after_budget
    (passes : Nat → Nat → Bool) (bytes : Nat → Fin 256)
    (start : Cryptopals.Rsa39AdaptiveCursorTrace.RunState)
    (steps : Nat) (hBudget : 2^34 ≤ steps) :
    tagKey passes
      (Cryptopals.Rsa39AdaptiveCursorTrace.stateAt
        (chooseKey passes) bytes steps start) = none := by
  cases hTag : tagKey passes
      (Cryptopals.Rsa39AdaptiveCursorTrace.stateAt
        (chooseKey passes) bytes steps start) with
  | none => rfl
  | some call =>
      have hLower := stateAt_live_rank_ge_steps passes bytes
        start steps call hTag
      have hUpper := chronologicalRank_lt call.1
      omega

theorem stateAt_live_rank_strict
    (passes : Nat → Nat → Bool) (bytes : Nat → Fin 256)
    (start : Cryptopals.Rsa39AdaptiveCursorTrace.RunState)
    (steps : Nat) (hPositive : 0 < steps)
    (before after : CallSlot × Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (hBefore : tagKey passes start = some before)
    (hAfter : tagKey passes
      (Cryptopals.Rsa39AdaptiveCursorTrace.stateAt
        (chooseKey passes) bytes steps start) = some after) :
    chronologicalRank before.1 < chronologicalRank after.1 := by
  induction steps generalizing after with
  | zero => omega
  | succ steps ih =>
      let prior := Cryptopals.Rsa39AdaptiveCursorTrace.stateAt
        (chooseKey passes) bytes steps start
      have hNext : tagKey passes
          (Cryptopals.Rsa39AdaptiveCursorTrace.advance
            (chooseKey passes) bytes prior) = some after := by
        simpa only [prior,
          Cryptopals.Rsa39AdaptiveCursorTrace.stateAt] using hAfter
      cases hPrior : tagKey passes prior with
      | none =>
          have hStable := advance_no_key_call passes bytes prior hPrior
          rw [hStable, hPrior] at hNext
          cases hNext
      | some middle =>
          have hLast := tagKey_advance_rank passes bytes prior
            middle after hPrior hNext
          cases steps with
          | zero =>
              have hAtZero : tagKey passes start = some middle := by
                simpa only [prior,
                  Cryptopals.Rsa39AdaptiveCursorTrace.stateAt]
                  using hPrior
              have hSame : middle = before := by
                rw [hBefore] at hAtZero
                exact Option.some.inj hAtZero.symm
              rw [hSame] at hLast
              exact hLast
          | succ earlier =>
              have hFirst := ih (by omega) middle hPrior
              exact lt_trans hFirst hLast

/-- The same potential source call cannot be revisited after any positive
number of actual sampler calls, even if its `CallSpec` would be unchanged. -/
theorem no_repeated_live_slot
    (passes : Nat → Nat → Bool) (bytes : Nat → Fin 256)
    (start : Cryptopals.Rsa39AdaptiveCursorTrace.RunState)
    (steps : Nat) (hPositive : 0 < steps)
    (firstSpec laterSpec : Cryptopals.Rsa39AdaptiveCursorTrace.CallSpec)
    (slot : CallSlot)
    (hFirst : tagKey passes start = some (slot, firstSpec))
    (hLater : tagKey passes
      (Cryptopals.Rsa39AdaptiveCursorTrace.stateAt
        (chooseKey passes) bytes steps start) =
          some (slot, laterSpec)) : False := by
  have hRank := stateAt_live_rank_strict passes bytes start
    steps hPositive (slot, firstSpec) (slot, laterSpec) hFirst hLater
  exact Nat.lt_irrefl _ hRank

/-- The next pair round begins strictly after all calls in this round. -/
theorem rank_before_next_round (first second : CallSlot)
    (round : RoundIndex) (nextRound : RoundIndex)
    (hFirst : (match first with
      | .inl position => position.1
      | .inr position => position.1) = round)
    (hSecond : (match second with
      | .inl position => position.1
      | .inr position => position.1) = nextRound)
    (hNext : round.val < nextRound.val) :
    chronologicalRank first < chronologicalRank second := by
  cases first with
  | inl first =>
      obtain ⟨r₁, s₁, c₁, k₁⟩ := first
      cases second with
      | inl second =>
          obtain ⟨r₂, s₂, c₂, k₂⟩ := second
          simp only at hFirst hSecond
          subst r₁
          subst r₂
          have hs₁ := s₁.isLt
          have hc₁ := c₁.isLt
          have hk₁ := k₁.isLt
          simp only [chronologicalRank, primeSpan, roundSpan]
          omega
      | inr second =>
          obtain ⟨r₂, s₂, k₂⟩ := second
          simp only at hFirst hSecond
          subst r₁
          subst r₂
          have hs₁ := s₁.isLt
          have hc₁ := c₁.isLt
          have hk₁ := k₁.isLt
          simp only [chronologicalRank, primeSpan, roundSpan]
          omega
  | inr first =>
      obtain ⟨r₁, s₁, k₁⟩ := first
      cases second with
      | inl second =>
          obtain ⟨r₂, s₂, c₂, k₂⟩ := second
          simp only at hFirst hSecond
          subst r₁
          subst r₂
          have hs₁ := s₁.isLt
          have hk₁ := k₁.isLt
          simp only [chronologicalRank, primeSpan, roundSpan]
          omega
      | inr second =>
          obtain ⟨r₂, s₂, k₂⟩ := second
          simp only at hFirst hSecond
          subst r₁
          subst r₂
          have hs₁ := s₁.isLt
          have hk₁ := k₁.isLt
          simp only [chronologicalRank, primeSpan, roundSpan]
          omega

end Cryptopals.Rsa39ExecutionOrder
