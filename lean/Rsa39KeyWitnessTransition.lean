import Rsa39SlotSelector
import Rsa39MillerRabinHost

/-!
Exact source key-controller transitions after a successful sampled witness.
The first/second prime searches and both FromPrimes rechecks have different
next phases; the 80th success must not be mistaken for another witness call.
-/

namespace Cryptopals.Rsa39KeyWitnessTransition

open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39SlotSelector

set_option exponentiation.threshold 1000000

theorem first_witness_success_transition
    (round trial word passed value : Nat)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    keyPhaseStep witnessPass
      (.first round (.witness trial word passed)) (some value) =
        if passed + 1 = 80 then
          .second round word (.candidate 0)
        else .first round (.witness trial word (passed + 1)) := by
  by_cases hLast : passed = 79
  · simp [keyPhaseStep, primePhaseStep, witnessAccepted, hPass, hLast]
  · simp [keyPhaseStep, primePhaseStep, witnessAccepted, hPass, hLast]

theorem second_witness_success_transition
    (round firstWord trial word passed value : Nat)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    keyPhaseStep witnessPass
      (.second round firstWord (.witness trial word passed))
      (some value) =
        if passed + 1 = 80 then
          if pairReady firstWord word then
            .recheckFirst round firstWord word 0
          else .first (round + 1) (.candidate 0)
        else .second round firstWord (.witness trial word (passed + 1)) := by
  by_cases hLast : passed = 79
  · simp [keyPhaseStep, primePhaseStep, witnessAccepted, hPass, hLast]
  · simp [keyPhaseStep, primePhaseStep, witnessAccepted, hPass, hLast]

theorem first_recheck_success_transition
    (round firstWord secondWord used value : Nat)
    (hPass : witnessPass (candidateWord firstWord) (2 + value) = true) :
    keyPhaseStep witnessPass
      (.recheckFirst round firstWord secondWord used) (some value) =
        if used + 1 = 80 then
          .recheckSecond round firstWord secondWord 0
        else .recheckFirst round firstWord secondWord (used + 1) := by
  simp [keyPhaseStep, hPass]

theorem second_recheck_success_transition
    (round firstWord secondWord used value : Nat)
    (hPass : witnessPass (candidateWord secondWord) (2 + value) = true) :
    keyPhaseStep witnessPass
      (.recheckSecond round firstWord secondWord used) (some value) =
        if used + 1 = 80 then .found firstWord secondWord
        else .recheckSecond round firstWord secondWord (used + 1) := by
  simp [keyPhaseStep, hPass]

/-- A passing nonfinal witness stays in the same first-prime candidate and
advances exactly one source ordinal. -/
theorem first_witness_next_call
    (round trial word passed value : Nat)
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hPassed : passed + 1 < 80)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    callOfKeyPhase
      (keyPhaseStep witnessPass
        (.first round (.witness trial word passed)) (some value)) =
      some (Sum.inl
        (⟨round, hRound⟩, (⟨0, by decide⟩ : SideIndex),
          ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩),
        witnessSpec (candidateWord word)) := by
  rw [first_witness_success_transition round trial word passed value hPass]
  have hNotLast : passed ≠ 79 := by omega
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  simp [hNotLast, callOfKeyPhase, primeCallOfPhase,
    hRound, hPassed, hTrial']

/-- A passing nonfinal witness stays in the same second-prime candidate and
advances exactly one source ordinal. -/
theorem second_witness_next_call
    (round firstWord trial word passed value : Nat)
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hPassed : passed + 1 < 80)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    callOfKeyPhase
      (keyPhaseStep witnessPass
        (.second round firstWord (.witness trial word passed))
          (some value)) =
      some (Sum.inl
        (⟨round, hRound⟩, (⟨1, by decide⟩ : SideIndex),
          ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩),
        witnessSpec (candidateWord word)) := by
  rw [second_witness_success_transition
    round firstWord trial word passed value hPass]
  have hNotLast : passed ≠ 79 := by omega
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  simp [hNotLast, callOfKeyPhase, primeCallOfPhase,
    hRound, hPassed, hTrial']

theorem keyPhaseAt_append_one
    (passes : Nat → Nat → Bool)
    (answers : List (Option Nat)) (result : Option Nat) :
    keyPhaseAt passes (answers ++ [result]) =
      keyPhaseStep passes (keyPhaseAt passes answers) result := by
  simp [keyPhaseAt, List.foldl_append]

/-- For a nonfinal witness, the inner prime controller requests ordinal
`passed+2` exactly when the bounded sampler returned a passing value. A
rejected witness instead returns to ordinal zero of the next candidate. -/
theorem prime_next_witness_iff
    (trial word passed : Nat) (result : Option Nat)
    (hTrial : trial < 2^17) (hPassed : passed + 1 < 80) :
    primeCallOfPhase
      (primePhaseStep witnessPass (.witness trial word passed) result) =
        some (⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩,
          witnessSpec (candidateWord word)) ↔
      ∃ value, result = some value ∧
        witnessPass (candidateWord word) (2 + value) = true := by
  cases result with
  | none =>
      simp [primePhaseStep, primeCallOfPhase]
  | some value =>
      by_cases hPass : witnessPass (candidateWord word) (2 + value) = true
      · have hNotLast : passed ≠ 79 := by omega
        have hTrial' : trial < 131072 := by
          simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
        simp [primePhaseStep, witnessAccepted, hPass, hNotLast,
          primeCallOfPhase, hTrial', hPassed]
      · have hFalse : witnessPass (candidateWord word) (2 + value) = false :=
          Bool.eq_false_iff.mpr hPass
        simp [primePhaseStep, witnessAccepted, hFalse,
          primeCallOfPhase]

/-- After the actual bounded byte sampler returns a passing nonfinal
first-prime witness, `advance` emits precisely the next tagged witness call.
Its cursor is the sampler's consumed-byte cursor, not a fixed stride. -/
theorem first_witness_advance_next_tag
    (bytes : Nat → Fin 256) (state : RunState)
    (round trial word passed value : Nat)
    (hPhase : keyPhaseAt witnessPass state.answers =
      .first round (.witness trial word passed))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hPassed : passed + 1 < 80)
    (hSample :
      (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 =
        some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    tagKey witnessPass (advance (chooseKey witnessPass) bytes state) =
      some (Sum.inl
        (⟨round, hRound⟩, (⟨0, by decide⟩ : SideIndex),
          ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩),
        witnessSpec (candidateWord word)) ∧
    (advance (chooseKey witnessPass) bytes state).cursor =
      (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).2 := by
  have hBefore : passed < 80 := by omega
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  have hChoose : chooseKey witnessPass state =
      some (witnessSpec (candidateWord word)) := by
    simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial', hBefore]
  constructor
  · simp only [tagKey, advance, hChoose]
    change callOfKeyPhase
      (keyPhaseAt witnessPass
        (state.answers ++
          [(sampleLoop (candidateWord word - 3) 128 bytes 256
            state.cursor).1])) = _
    rw [keyPhaseAt_append_one, hPhase, hSample]
    exact first_witness_next_call round trial word passed value
      hRound hTrial hPassed hPass
  · simp [advance, hChoose, witnessSpec]

/-- The same cursor/tag transition for the second-prime search. -/
theorem second_witness_advance_next_tag
    (bytes : Nat → Fin 256) (state : RunState)
    (round firstWord trial word passed value : Nat)
    (hPhase : keyPhaseAt witnessPass state.answers =
      .second round firstWord (.witness trial word passed))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hPassed : passed + 1 < 80)
    (hSample :
      (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 =
        some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    tagKey witnessPass (advance (chooseKey witnessPass) bytes state) =
      some (Sum.inl
        (⟨round, hRound⟩, (⟨1, by decide⟩ : SideIndex),
          ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩),
        witnessSpec (candidateWord word)) ∧
    (advance (chooseKey witnessPass) bytes state).cursor =
      (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).2 := by
  have hBefore : passed < 80 := by omega
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  have hChoose : chooseKey witnessPass state =
      some (witnessSpec (candidateWord word)) := by
    simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial', hBefore]
  constructor
  · simp only [tagKey, advance, hChoose]
    change callOfKeyPhase
      (keyPhaseAt witnessPass
        (state.answers ++
          [(sampleLoop (candidateWord word - 3) 128 bytes 256
            state.cursor).1])) = _
    rw [keyPhaseAt_append_one, hPhase, hSample]
    exact second_witness_next_call round firstWord trial word passed value
      hRound hTrial hPassed hPass
  · simp [advance, hChoose, witnessSpec]

/-- Exact next-call event equality for a live nonfinal first-prime witness.
This is the controller-level `hNext` direction in both directions, including
sampler `none` and a rejecting Miller--Rabin report. -/
theorem first_witness_advance_next_tag_iff
    (bytes : Nat → Fin 256) (state : RunState)
    (round trial word passed : Nat)
    (hPhase : keyPhaseAt witnessPass state.answers =
      .first round (.witness trial word passed))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hPassed : passed + 1 < 80) :
    tagKey witnessPass (advance (chooseKey witnessPass) bytes state) =
      some (Sum.inl
        (⟨round, hRound⟩, (⟨0, by decide⟩ : SideIndex),
          ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩),
        witnessSpec (candidateWord word)) ↔
      ∃ value,
        (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 =
          some value ∧
        witnessPass (candidateWord word) (2 + value) = true := by
  have hBefore : passed < 80 := by omega
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  have hChoose : chooseKey witnessPass state =
      some (witnessSpec (candidateWord word)) := by
    simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial', hBefore]
  cases hResult :
      (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 with
  | none =>
      simp [advance, hChoose, tagKey, keyPhaseAt_append_one,
        hPhase, keyPhaseStep, primePhaseStep, witnessSpec,
        callOfKeyPhase, hResult]
  | some value =>
      by_cases hPass : witnessPass (candidateWord word) (2 + value) = true
      · have hNext := (first_witness_advance_next_tag bytes state
          round trial word passed value hPhase hRound hTrial
          hPassed hResult hPass).1
        simp [hNext, hPass]
      · have hFalse : witnessPass (candidateWord word) (2 + value) = false :=
          Bool.eq_false_iff.mpr hPass
        simp [advance, hChoose, tagKey, keyPhaseAt_append_one,
          hPhase, keyPhaseStep, primePhaseStep, witnessAccepted,
          witnessSpec, hResult, hFalse, callOfKeyPhase, primeCallOfPhase]

/-- Exact next-call event equality for a live nonfinal second-prime witness. -/
theorem second_witness_advance_next_tag_iff
    (bytes : Nat → Fin 256) (state : RunState)
    (round firstWord trial word passed : Nat)
    (hPhase : keyPhaseAt witnessPass state.answers =
      .second round firstWord (.witness trial word passed))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hPassed : passed + 1 < 80) :
    tagKey witnessPass (advance (chooseKey witnessPass) bytes state) =
      some (Sum.inl
        (⟨round, hRound⟩, (⟨1, by decide⟩ : SideIndex),
          ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩),
        witnessSpec (candidateWord word)) ↔
      ∃ value,
        (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 =
          some value ∧
        witnessPass (candidateWord word) (2 + value) = true := by
  have hBefore : passed < 80 := by omega
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  have hChoose : chooseKey witnessPass state =
      some (witnessSpec (candidateWord word)) := by
    simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial', hBefore]
  cases hResult :
      (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 with
  | none =>
      simp [advance, hChoose, tagKey, keyPhaseAt_append_one,
        hPhase, keyPhaseStep, primePhaseStep, witnessSpec,
        callOfKeyPhase, hResult]
  | some value =>
      by_cases hPass : witnessPass (candidateWord word) (2 + value) = true
      · have hNext := (second_witness_advance_next_tag bytes state
          round firstWord trial word passed value hPhase hRound hTrial
          hPassed hResult hPass).1
        simp [hNext, hPass]
      · have hFalse : witnessPass (candidateWord word) (2 + value) = false :=
          Bool.eq_false_iff.mpr hPass
        simp [advance, hChoose, tagKey, keyPhaseAt_append_one,
          hPhase, keyPhaseStep, primePhaseStep, witnessAccepted,
          witnessSpec, hResult, hFalse, callOfKeyPhase, primeCallOfPhase]

/-- The eightieth passing witness moves the first-prime search to the
second-prime search. A sampler abort or rejecting witness cannot do so. -/
theorem first_final_witness_advance_phase_iff
    (bytes : Nat → Fin 256) (state : RunState)
    (round trial word : Nat)
    (hPhase : keyPhaseAt witnessPass state.answers =
      .first round (.witness trial word 79))
    (hRound : round < 256) (hTrial : trial < 2^17) :
    keyPhaseAt witnessPass
      (advance (chooseKey witnessPass) bytes state).answers =
        .second round word (.candidate 0) ↔
      ∃ value,
        (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 =
          some value ∧
        witnessPass (candidateWord word) (2 + value) = true := by
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  have hChoose : chooseKey witnessPass state =
      some (witnessSpec (candidateWord word)) := by
    simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial']
  cases hResult :
      (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 with
  | none =>
      simp [advance, hChoose, keyPhaseAt_append_one,
        hPhase, keyPhaseStep, primePhaseStep, witnessSpec, hResult]
  | some value =>
      by_cases hPass : witnessPass (candidateWord word) (2 + value) = true
      · simp [advance, hChoose, keyPhaseAt_append_one,
          hPhase, first_witness_success_transition,
          witnessSpec, hResult, hPass]
      · have hFalse : witnessPass (candidateWord word) (2 + value) = false :=
          Bool.eq_false_iff.mpr hPass
        simp [advance, hChoose, keyPhaseAt_append_one,
          hPhase, keyPhaseStep, primePhaseStep, witnessAccepted,
          witnessSpec, hResult, hFalse]

/-- The eightieth passing witness in the second-prime search reaches the
source's pair-width decision, which either begins rechecks or retries. -/
theorem second_final_witness_advance_phase_iff
    (bytes : Nat → Fin 256) (state : RunState)
    (round firstWord trial word : Nat)
    (hPhase : keyPhaseAt witnessPass state.answers =
      .second round firstWord (.witness trial word 79))
    (hRound : round < 256) (hTrial : trial < 2^17) :
    keyPhaseAt witnessPass
      (advance (chooseKey witnessPass) bytes state).answers =
        (if pairReady firstWord word then
          .recheckFirst round firstWord word 0
         else .first (round + 1) (.candidate 0)) ↔
      ∃ value,
        (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 =
          some value ∧
        witnessPass (candidateWord word) (2 + value) = true := by
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  have hChoose : chooseKey witnessPass state =
      some (witnessSpec (candidateWord word)) := by
    simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial']
  cases hResult :
      (sampleLoop (candidateWord word - 3) 128 bytes 256 state.cursor).1 with
  | none =>
      simp [advance, hChoose, keyPhaseAt_append_one,
        hPhase, keyPhaseStep, primePhaseStep, witnessSpec, hResult]
      split_ifs <;> simp
  | some value =>
      by_cases hPass : witnessPass (candidateWord word) (2 + value) = true
      · simp [advance, hChoose, keyPhaseAt_append_one,
          hPhase, second_witness_success_transition,
          witnessSpec, hResult, hPass]
      · have hFalse : witnessPass (candidateWord word) (2 + value) = false :=
          Bool.eq_false_iff.mpr hPass
        simp [advance, hChoose, keyPhaseAt_append_one,
          hPhase, keyPhaseStep, primePhaseStep, witnessAccepted,
          witnessSpec, hResult, hFalse]
        split_ifs <;> simp

/-- A passing nonfinal first-prime witness produces a real finite selection
at the next source slot, with exactly the consumed-byte cursor. -/
theorem first_witness_next_selected_slot
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps round trial word passed value : Nat)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .first round (.witness trial word passed))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hPassed : passed + 1 < 80)
    (hSample :
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor).1 = some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    ∃ choice : SlotChoice,
      selectedSlot witnessPass bytes
        (Sum.inl (⟨round, hRound⟩,
          (⟨0, by decide⟩ : SideIndex),
          ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩)) ω = some choice ∧
      choice.1.val = steps + 1 ∧
      choice.2.1.val =
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256
          (runStateAt witnessPass
            (fun index => bytes index ω) steps).cursor).2 := by
  let state := runStateAt witnessPass (fun index => bytes index ω) steps
  let slot : CallSlot := Sum.inl
    (⟨round, hRound⟩, (⟨0, by decide⟩ : SideIndex),
      ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩)
  have hNext := first_witness_advance_next_tag
    (fun index => bytes index ω) state round trial word passed value
    hPhase hRound hTrial hPassed hSample hPass
  have hTag : tagKey witnessPass
      (runStateAt witnessPass (fun index => bytes index ω)
        (steps + 1)) =
        some (slot, witnessSpec (candidateWord word)) := by
    simpa only [state, slot, runStateAt, stateAt] using hNext.1
  obtain ⟨choice, hSelected, hStep, hCursor, _⟩ :=
    selectedSlot_of_tag witnessPass bytes slot ω (steps + 1)
      (witnessSpec (candidateWord word)) hTag
  refine ⟨choice, hSelected, hStep, ?_⟩
  calc
    choice.2.1.val =
        (runStateAt witnessPass (fun index => bytes index ω)
          (steps + 1)).cursor := hCursor
    _ = (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256 state.cursor).2 := by
          simpa only [state, runStateAt, stateAt] using hNext.2

/-- The same finite selected-slot and consumed-cursor refinement for a
passing nonfinal witness in the second-prime search. -/
theorem second_witness_next_selected_slot
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps round firstWord trial word passed value : Nat)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round firstWord (.witness trial word passed))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hPassed : passed + 1 < 80)
    (hSample :
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor).1 = some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    ∃ choice : SlotChoice,
      selectedSlot witnessPass bytes
        (Sum.inl (⟨round, hRound⟩,
          (⟨1, by decide⟩ : SideIndex),
          ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩)) ω = some choice ∧
      choice.1.val = steps + 1 ∧
      choice.2.1.val =
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256
          (runStateAt witnessPass
            (fun index => bytes index ω) steps).cursor).2 := by
  let state := runStateAt witnessPass (fun index => bytes index ω) steps
  let slot : CallSlot := Sum.inl
    (⟨round, hRound⟩, (⟨1, by decide⟩ : SideIndex),
      ⟨trial, hTrial⟩, ⟨passed + 2, by omega⟩)
  have hNext := second_witness_advance_next_tag
    (fun index => bytes index ω) state round firstWord trial word
    passed value hPhase hRound hTrial hPassed hSample hPass
  have hTag : tagKey witnessPass
      (runStateAt witnessPass (fun index => bytes index ω)
        (steps + 1)) =
        some (slot, witnessSpec (candidateWord word)) := by
    simpa only [state, slot, runStateAt, stateAt] using hNext.1
  obtain ⟨choice, hSelected, hStep, hCursor, _⟩ :=
    selectedSlot_of_tag witnessPass bytes slot ω (steps + 1)
      (witnessSpec (candidateWord word)) hTag
  refine ⟨choice, hSelected, hStep, ?_⟩
  calc
    choice.2.1.val =
        (runStateAt witnessPass (fun index => bytes index ω)
          (steps + 1)).cursor := hCursor
    _ = (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256 state.cursor).2 := by
          simpa only [state, runStateAt, stateAt] using hNext.2

end Cryptopals.Rsa39KeyWitnessTransition
