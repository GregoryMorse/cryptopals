import Rsa39KeyWitnessLog
import Rsa39KeyWitnessTransition

/-!
The answer-log certificate is linked to live, finite source witness slots.
For each prime-search side, a logged witness prefix determines the exact
current call ordinal, the already consumed byte cursor, and the screened
candidate word. The full 80-slot history and its probability union remain
separate obligations.
-/

namespace Cryptopals.Rsa39KeyWitnessSlots

open Cryptopals.Rsa39KeyWitnessLog
open Cryptopals.Rsa39WitnessLog
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39KeyWitnessTransition
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39MillerRabinSource

theorem loggedKeyAt_append_one (answers : List (Option Nat))
    (result : Option Nat) :
    loggedKeyAt (answers ++ [result]) =
      loggedKeyStep (loggedKeyAt answers) result := by
  simp [loggedKeyAt, List.foldl_append]

/-- A live first-prime witness prefix is the suffix of actual answers and
selects the precise finite source slot at the actual byte cursor. -/
theorem first_live_witness_selected
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps round trial word : Nat) (values : List Nat)
    (hLogged : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .first round (.witness trial word values))
    (hRound : round < 256) (hTrial : trial < 2^17) :
    ∃ choice : SlotChoice, ∃ prior : List (Option Nat),
      selectedSlot witnessPass bytes
        (Sum.inl (⟨round, hRound⟩,
          (⟨0, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
          ⟨values.length + 1, by
            have hGood := goodKey_loggedAt
              (runStateAt witnessPass
                (fun index => bytes index ω) steps).answers
            rw [hLogged] at hGood
            have hLength : values.length < 80 := hGood.1
            omega⟩)) ω = some choice ∧
      choice.1.val = steps ∧
      choice.2.1.val =
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor ∧
      (runStateAt witnessPass
        (fun index => bytes index ω) steps).answers =
          prior ++ [some word] ++ values.map some ∧
      candidateScreen (candidateWord word) = true ∧
      choice.2.2.toCallSpec = witnessSpec (candidateWord word) := by
  let state := runStateAt witnessPass (fun index => bytes index ω) steps
  have hGood := goodKey_loggedAt state.answers
  rw [hLogged] at hGood
  have hCertified : values.length < 80 ∧ allPass word values ∧
      candidateScreen (candidateWord word) = true := by
    simpa [GoodKey, GoodLog] using hGood
  have hPhase : keyPhaseAt witnessPass state.answers =
      .first round (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt state.answers
    rw [hLogged] at hErase
    exact hErase.symm
  have hTag : tagKey witnessPass state =
      some (Sum.inl (⟨round, hRound⟩,
        (⟨0, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
        ⟨values.length + 1, by omega⟩),
        witnessSpec (candidateWord word)) := by
    have hTrial' : trial < 131072 := by
      simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
    simp [tagKey, hPhase, callOfKeyPhase, primeCallOfPhase,
      hRound, hTrial', hCertified.1]
  obtain ⟨choice, hSelected, hStep, hCursor, hSpec⟩ :=
    selectedSlot_of_tag witnessPass bytes
      (Sum.inl (⟨round, hRound⟩,
        (⟨0, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
        ⟨values.length + 1, by omega⟩)) ω steps
      (witnessSpec (candidateWord word)) hTag
  have hTrace := traceKey_loggedAt state.answers
  rw [hLogged] at hTrace
  obtain ⟨prior, hAnswers⟩ := hTrace
  exact ⟨choice, prior, hSelected, hStep, hCursor,
    hAnswers, hCertified.2.2, hSpec⟩

/-- The same selected-slot and cursor refinement for a live second-prime
witness prefix. -/
theorem second_live_witness_selected
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps round firstWord trial word : Nat)
    (firstValues values : List Nat)
    (hLogged : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round firstWord firstValues
          (.witness trial word values))
    (hRound : round < 256) (hTrial : trial < 2^17) :
    ∃ choice : SlotChoice, ∃ prior : List (Option Nat),
      selectedSlot witnessPass bytes
        (Sum.inl (⟨round, hRound⟩,
          (⟨1, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
          ⟨values.length + 1, by
            have hGood := goodKey_loggedAt
              (runStateAt witnessPass
                (fun index => bytes index ω) steps).answers
            rw [hLogged] at hGood
            have hLength : values.length < 80 := hGood.2.1
            omega⟩)) ω = some choice ∧
      choice.1.val = steps ∧
      choice.2.1.val =
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor ∧
      (runStateAt witnessPass
        (fun index => bytes index ω) steps).answers =
          prior ++ [some word] ++ values.map some ∧
      candidateScreen (candidateWord word) = true ∧
      choice.2.2.toCallSpec = witnessSpec (candidateWord word) := by
  let state := runStateAt witnessPass (fun index => bytes index ω) steps
  have hGood := goodKey_loggedAt state.answers
  rw [hLogged] at hGood
  have hCertified : values.length < 80 ∧ allPass word values ∧
      candidateScreen (candidateWord word) = true := by
    simpa [GoodKey, GoodLog] using hGood.2
  have hPhase : keyPhaseAt witnessPass state.answers =
      .second round firstWord (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt state.answers
    rw [hLogged] at hErase
    exact hErase.symm
  have hTag : tagKey witnessPass state =
      some (Sum.inl (⟨round, hRound⟩,
        (⟨1, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
        ⟨values.length + 1, by omega⟩),
        witnessSpec (candidateWord word)) := by
    have hTrial' : trial < 131072 := by
      simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
    simp [tagKey, hPhase, callOfKeyPhase, primeCallOfPhase,
      hRound, hTrial', hCertified.1]
  obtain ⟨choice, hSelected, hStep, hCursor, hSpec⟩ :=
    selectedSlot_of_tag witnessPass bytes
      (Sum.inl (⟨round, hRound⟩,
        (⟨1, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
        ⟨values.length + 1, by omega⟩)) ω steps
      (witnessSpec (candidateWord word)) hTag
  have hTrace := traceKey_loggedAt state.answers
  rw [hLogged] at hTrace
  obtain ⟨_, hWitnessTrace⟩ := hTrace
  obtain ⟨prior, hAnswers⟩ := hWitnessTrace
  exact ⟨choice, prior, hSelected, hStep, hCursor,
    hAnswers, hCertified.2.2, hSpec⟩

/-- A passing nonfinal witness logged in the first search produces the
immediately next selected ordinal and the sampler's consumed-byte cursor. -/
theorem first_logged_witness_next_selected
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps round trial word value : Nat) (values : List Nat)
    (hLogged : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .first round (.witness trial word values))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hNonfinal : values.length + 1 < 80)
    (hSample :
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor).1 = some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    ∃ choice : SlotChoice,
      selectedSlot witnessPass bytes
        (Sum.inl (⟨round, hRound⟩,
          (⟨0, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
          ⟨values.length + 2, by omega⟩)) ω = some choice ∧
      choice.1.val = steps + 1 ∧
      choice.2.1.val =
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256
          (runStateAt witnessPass
            (fun index => bytes index ω) steps).cursor).2 := by
  have hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) steps).answers =
        .first round (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt
      (runStateAt witnessPass
        (fun index => bytes index ω) steps).answers
    rw [hLogged] at hErase
    exact hErase.symm
  exact first_witness_next_selected_slot bytes ω steps round trial word
    values.length value hPhase hRound hTrial hNonfinal hSample hPass

/-- The corresponding next-ordinal and byte-cursor refinement in the
second-prime search. -/
theorem second_logged_witness_next_selected
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps round firstWord trial word value : Nat)
    (firstValues values : List Nat)
    (hLogged : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round firstWord firstValues
          (.witness trial word values))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hNonfinal : values.length + 1 < 80)
    (hSample :
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor).1 = some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    ∃ choice : SlotChoice,
      selectedSlot witnessPass bytes
        (Sum.inl (⟨round, hRound⟩,
          (⟨1, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
          ⟨values.length + 2, by omega⟩)) ω = some choice ∧
      choice.1.val = steps + 1 ∧
      choice.2.1.val =
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256
          (runStateAt witnessPass
            (fun index => bytes index ω) steps).cursor).2 := by
  have hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) steps).answers =
        .second round firstWord (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt
      (runStateAt witnessPass
        (fun index => bytes index ω) steps).answers
    rw [hLogged] at hErase
    exact hErase.symm
  exact second_witness_next_selected_slot bytes ω steps round firstWord
    trial word values.length value hPhase hRound hTrial hNonfinal
    hSample hPass

/-- The next real source call appends precisely the sampled value to the
first-prime witness log and advances to the consumed-byte cursor. -/
theorem first_logged_witness_advance_values
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps round trial word value : Nat) (values : List Nat)
    (hLogged : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .first round (.witness trial word values))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hNonfinal : values.length + 1 < 80)
    (hSample :
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor).1 = some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) (steps + 1)).answers =
        .first round (.witness trial word (values ++ [value])) ∧
    (runStateAt witnessPass
      (fun index => bytes index ω) (steps + 1)).cursor =
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor).2 := by
  let state := runStateAt witnessPass (fun index => bytes index ω) steps
  have hGood := goodKey_loggedAt state.answers
  rw [hLogged] at hGood
  have hLength : values.length < 80 := hGood.1
  have hPhase : keyPhaseAt witnessPass state.answers =
      .first round (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt state.answers
    rw [hLogged] at hErase
    exact hErase.symm
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  have hChoose : chooseKey witnessPass state =
      some (witnessSpec (candidateWord word)) := by
    simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial', hLength]
  have hSampleState :
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256 state.cursor).1 = some value := by
    simpa only [state] using hSample
  have hResult :
      (runStateAt witnessPass
        (fun index => bytes index ω) (steps + 1)).answers =
        state.answers ++ [some value] := by
    change (advance (chooseKey witnessPass)
      (fun index => bytes index ω) state).answers = _
    simp [advance, hChoose, witnessSpec, hSampleState]
  have hCursor :
      (runStateAt witnessPass
        (fun index => bytes index ω) (steps + 1)).cursor =
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256 state.cursor).2 := by
    change (advance (chooseKey witnessPass)
      (fun index => bytes index ω) state).cursor = _
    simp [advance, hChoose, witnessSpec]
  constructor
  · rw [hResult, loggedKeyAt_append_one, hLogged]
    have hNot79 : values.length ≠ 79 := by omega
    simp [loggedKeyStep, loggedStep, hPass, hNot79]
  · exact hCursor

/-- A passing nonfinal second-prime source call appends exactly its sampled
value and consumes precisely the bytes returned by the bounded sampler. -/
theorem second_logged_witness_advance_values
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps round firstWord trial word value : Nat)
    (firstValues values : List Nat)
    (hLogged : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round firstWord firstValues
          (.witness trial word values))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hNonfinal : values.length + 1 < 80)
    (hSample :
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor).1 = some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) (steps + 1)).answers =
        .second round firstWord firstValues
          (.witness trial word (values ++ [value])) ∧
    (runStateAt witnessPass
      (fun index => bytes index ω) (steps + 1)).cursor =
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).cursor).2 := by
  let state := runStateAt witnessPass (fun index => bytes index ω) steps
  have hGood := goodKey_loggedAt state.answers
  rw [hLogged] at hGood
  have hLength : values.length < 80 := hGood.2.1
  have hPhase : keyPhaseAt witnessPass state.answers =
      .second round firstWord (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt state.answers
    rw [hLogged] at hErase
    exact hErase.symm
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  have hChoose : chooseKey witnessPass state =
      some (witnessSpec (candidateWord word)) := by
    simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial', hLength]
  have hSampleState :
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256 state.cursor).1 = some value := by
    simpa only [state] using hSample
  have hResult :
      (runStateAt witnessPass
        (fun index => bytes index ω) (steps + 1)).answers =
        state.answers ++ [some value] := by
    change (advance (chooseKey witnessPass)
      (fun index => bytes index ω) state).answers = _
    simp [advance, hChoose, witnessSpec, hSampleState]
  have hCursor :
      (runStateAt witnessPass
        (fun index => bytes index ω) (steps + 1)).cursor =
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256 state.cursor).2 := by
    change (advance (chooseKey witnessPass)
      (fun index => bytes index ω) state).cursor = _
    simp [advance, hChoose, witnessSpec]
  constructor
  · rw [hResult, loggedKeyAt_append_one, hLogged]
    have hNot79 : values.length ≠ 79 := by omega
    simp [loggedKeyStep, loggedStep, hPass, hNot79]
  · exact hCursor

end Cryptopals.Rsa39KeyWitnessSlots
