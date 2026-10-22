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
