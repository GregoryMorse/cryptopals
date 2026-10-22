import Rsa39AnswerSegment
import Rsa39WitnessOrigin
import Rsa39PairReadyTrace

/-!
The final source bridge for a reported RSA factor: combine the historical
controller start, its passing witness list, and the actual interpreter's
answer segment to identify every bounded-sampler result and selected slot.
-/

namespace Cryptopals.Rsa39ReportedWitnessRun

set_option exponentiation.threshold 1000000
set_option maxRecDepth 2048

open Cryptopals.Rsa39AnswerSegment
open Cryptopals.Rsa39AnswerPrefix
open Cryptopals.Rsa39WitnessOrigin
open Cryptopals.Rsa39PairReadyTrace
open Cryptopals.Rsa39WitnessRun
open Cryptopals.Rsa39WitnessLog
open Cryptopals.Rsa39KeyWitnessLog
open Cryptopals.Rsa39KeyWitnessSlots
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39SlotSelector

/-- Before each of the eighty recorded first-factor results, the key
controller is still on that same candidate and its exact prior-value list. -/
theorem first_logged_answer_prefix
    (pre : List (Option Nat)) (round trial word : Nat)
    (values : List Nat)
    (hStart : loggedKeyAt pre =
      .first round (.witness trial word []))
    (hPass : allPass word values)
    (k : Nat) (hk : k < 80) (hLength : values.length = 80) :
    loggedKeyAt (pre ++ (values.take k).map some) =
      .first round (.witness trial word (values.take k)) := by
  induction k with
  | zero => simpa using hStart
  | succ k ih =>
      have hk' : k < 80 := by omega
      have hIndex : k < values.length := by omega
      have hBefore := ih hk'
      have hPassValue : witnessPass (candidateWord word)
          (2 + values[k]) = true :=
        hPass values[k] (List.getElem_mem hIndex)
      have hNotFinal : min (k + 1) values.length ≠ 80 := by omega
      rw [List.take_succ_eq_append_getElem hIndex,
        List.map_append, List.map_singleton]
      rw [← List.append_assoc, loggedKeyAt_append_one, hBefore]
      simp [loggedKeyStep, loggedStep, hPassValue, hNotFinal]

theorem second_logged_answer_prefix
    (pre : List (Option Nat))
    (round firstWord trial word : Nat)
    (firstValues values : List Nat)
    (hStart : loggedKeyAt pre =
      .second round firstWord firstValues (.witness trial word []))
    (hPass : allPass word values)
    (k : Nat) (hk : k < 80) (hLength : values.length = 80) :
    loggedKeyAt (pre ++ (values.take k).map some) =
      .second round firstWord firstValues
        (.witness trial word (values.take k)) := by
  induction k with
  | zero => simpa using hStart
  | succ k ih =>
      have hk' : k < 80 := by omega
      have hIndex : k < values.length := by omega
      have hBefore := ih hk'
      have hPassValue : witnessPass (candidateWord word)
          (2 + values[k]) = true :=
        hPass values[k] (List.getElem_mem hIndex)
      have hNotFinal : min (k + 1) values.length ≠ 80 := by omega
      rw [List.take_succ_eq_append_getElem hIndex,
        List.map_append, List.map_singleton]
      rw [← List.append_assoc, loggedKeyAt_append_one, hBefore]
      simp [loggedKeyStep, loggedStep, hPassValue, hNotFinal]

/-- A live logged first-prime witness with an actual selected source call
has in-range indices and exactly the host's bounded witness sampler. -/
theorem first_live_choice_spec
    (answers : List (Option Nat)) (cursor round trial word : Nat)
    (values : List Nat) (spec : CallSpec)
    (hLogged : loggedKeyAt answers =
      .first round (.witness trial word values))
    (hChoose : chooseKey witnessPass ⟨answers, cursor⟩ = some spec) :
    round < 256 ∧ trial < 2^17 ∧
      spec = witnessSpec (candidateWord word) := by
  have hGood := goodKey_loggedAt answers
  rw [hLogged] at hGood
  have hLength : values.length < 80 := hGood.1
  have hPhase : keyPhaseAt witnessPass answers =
      .first round (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt answers
    rw [hLogged] at hErase
    exact hErase.symm
  by_cases hRound : round < 256
  · by_cases hTrial : trial < 2^17
    · have hTrial' : trial < 131072 := by
        simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
      have hExpected : chooseKey witnessPass ⟨answers, cursor⟩ =
          some (witnessSpec (candidateWord word)) := by
        simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
          primeCallOfPhase, hRound, hTrial', hLength]
      rw [hExpected] at hChoose
      cases hChoose
      exact ⟨hRound, hTrial, rfl⟩
    · have hTrial' : ¬trial < 131072 := by
        simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
      simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
        primeCallOfPhase, hRound, hTrial'] at hChoose
  · simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      hRound] at hChoose

theorem second_live_choice_spec
    (answers : List (Option Nat))
    (cursor round firstWord trial word : Nat)
    (firstValues values : List Nat) (spec : CallSpec)
    (hLogged : loggedKeyAt answers =
      .second round firstWord firstValues
        (.witness trial word values))
    (hChoose : chooseKey witnessPass ⟨answers, cursor⟩ = some spec) :
    round < 256 ∧ trial < 2^17 ∧
      spec = witnessSpec (candidateWord word) := by
  have hGood := goodKey_loggedAt answers
  rw [hLogged] at hGood
  have hLength : values.length < 80 := hGood.2.1
  have hPhase : keyPhaseAt witnessPass answers =
      .second round firstWord (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt answers
    rw [hLogged] at hErase
    exact hErase.symm
  by_cases hRound : round < 256
  · by_cases hTrial : trial < 2^17
    · have hTrial' : trial < 131072 := by
        simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
      have hExpected : chooseKey witnessPass ⟨answers, cursor⟩ =
          some (witnessSpec (candidateWord word)) := by
        simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
          primeCallOfPhase, hRound, hTrial', hLength]
      rw [hExpected] at hChoose
      cases hChoose
      exact ⟨hRound, hTrial, rfl⟩
    · have hTrial' : ¬trial < 131072 := by
        simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
      simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
        primeCallOfPhase, hRound, hTrial'] at hChoose
  · simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      hRound] at hChoose

/-- A reported first-factor answer segment fixes every actual source
witness sampler result, with the correct adaptive byte cursor and bounds. -/
theorem first_source_segment_sample_at
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (start final round trial word : Nat)
    (pre later : List (Option Nat)) (values : List Nat)
    (hOrder : start ≤ final)
    (hStartAnswers :
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers = pre)
    (hStartPhase : loggedKeyAt pre =
      .first round (.witness trial word []))
    (hFinal : (runStateAt witnessPass
      (fun index => bytes index ω) final).answers =
        pre ++ values.map some ++ later)
    (hLength : values.length = 80) (hPass : allPass word values)
    (k : Nat) (hk : k < 80) :
    round < 256 ∧ trial < 2^17 ∧
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor).1 =
          some values[k] := by
  let current := runStateAt witnessPass
    (fun index => bytes index ω) (start + k)
  obtain ⟨_, hCurrent⟩ := stateAt_segment_prefix
    (chooseKey witnessPass) (fun index => bytes index ω)
    sourceStart start final pre later values
    hOrder hStartAnswers hFinal k (by omega)
  have hLogged : loggedKeyAt current.answers =
      .first round (.witness trial word (values.take k)) := by
    change current.answers =
      pre ++ (values.take k).map some at hCurrent
    rw [hCurrent]
    exact first_logged_answer_prefix pre round trial word values
      hStartPhase hPass k hk hLength
  obtain ⟨spec, hChoose, hSample⟩ := stateAt_segment_sampled
    (chooseKey witnessPass) (fun index => bytes index ω)
    sourceStart start final pre later values
    hOrder hStartAnswers hFinal k (by omega)
  have hChoose' : chooseKey witnessPass
      ⟨current.answers, current.cursor⟩ = some spec := by
    change chooseKey witnessPass current = some spec at hChoose
    have hEta : (⟨current.answers, current.cursor⟩ : RunState) =
        current := by cases current; rfl
    rw [hEta]
    exact hChoose
  obtain ⟨hRound, hTrial, hSpec⟩ :=
    first_live_choice_spec current.answers current.cursor
      round trial word (values.take k) spec hLogged hChoose'
  refine ⟨hRound, hTrial, ?_⟩
  change (sampleLoop spec.bound spec.width
    (fun index => bytes index ω) 256 current.cursor).1 =
      some values[k] at hSample
  rw [hSpec] at hSample
  simpa [witnessSpec, current] using hSample

theorem second_source_segment_sample_at
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (start final round firstWord trial word : Nat)
    (firstValues : List Nat)
    (pre later : List (Option Nat)) (values : List Nat)
    (hOrder : start ≤ final)
    (hStartAnswers :
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers = pre)
    (hStartPhase : loggedKeyAt pre =
      .second round firstWord firstValues (.witness trial word []))
    (hFinal : (runStateAt witnessPass
      (fun index => bytes index ω) final).answers =
        pre ++ values.map some ++ later)
    (hLength : values.length = 80) (hPass : allPass word values)
    (k : Nat) (hk : k < 80) :
    round < 256 ∧ trial < 2^17 ∧
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor).1 =
          some values[k] := by
  let current := runStateAt witnessPass
    (fun index => bytes index ω) (start + k)
  obtain ⟨_, hCurrent⟩ := stateAt_segment_prefix
    (chooseKey witnessPass) (fun index => bytes index ω)
    sourceStart start final pre later values
    hOrder hStartAnswers hFinal k (by omega)
  have hLogged : loggedKeyAt current.answers =
      .second round firstWord firstValues
        (.witness trial word (values.take k)) := by
    change current.answers =
      pre ++ (values.take k).map some at hCurrent
    rw [hCurrent]
    exact second_logged_answer_prefix pre round firstWord trial word
      firstValues values hStartPhase hPass k hk hLength
  obtain ⟨spec, hChoose, hSample⟩ := stateAt_segment_sampled
    (chooseKey witnessPass) (fun index => bytes index ω)
    sourceStart start final pre later values
    hOrder hStartAnswers hFinal k (by omega)
  have hChoose' : chooseKey witnessPass
      ⟨current.answers, current.cursor⟩ = some spec := by
    change chooseKey witnessPass current = some spec at hChoose
    have hEta : (⟨current.answers, current.cursor⟩ : RunState) =
        current := by cases current; rfl
    rw [hEta]
    exact hChoose
  obtain ⟨hRound, hTrial, hSpec⟩ :=
    second_live_choice_spec current.answers current.cursor
      round firstWord trial word firstValues (values.take k)
      spec hLogged hChoose'
  refine ⟨hRound, hTrial, ?_⟩
  change (sampleLoop spec.bound spec.width
    (fun index => bytes index ω) 256 current.cursor).1 =
      some values[k] at hSample
  rw [hSpec] at hSample
  simpa [witnessSpec, current] using hSample

/-- A completed first-factor origin in a real source execution supplies all
eighty actual sampler-result premises of the forward run theorem. -/
theorem first_origin_source_samples
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final round word : Nat) (values : List Nat)
    (hOrigin : FirstOrigin round word values
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers)
    (hComplete : CompleteWitnesses word values) :
    ∃ trial start : Nat, ∃ pre later : List (Option Nat),
      start ≤ final ∧ round < 256 ∧ trial < 2^17 ∧
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers = pre ∧
      loggedKeyAt pre = .first round (.witness trial word []) ∧
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          pre ++ values.map some ++ later ∧
      ∀ k < 80,
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256
          (runStateAt witnessPass
            (fun index => bytes index ω) (start + k)).cursor).1 =
            some (sampleAt values k) := by
  obtain ⟨trial, prior, later, hAnswers, hStart⟩ := hOrigin
  let pre : List (Option Nat) := prior ++ [some word]
  have hFinal :
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          pre ++ values.map some ++ later := by
    simpa [pre, List.append_assoc] using hAnswers
  have hLength : pre.length ≤
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers.length := by
    rw [hFinal]
    simp [List.length_append]
  obtain ⟨start, hOrder, hPrefix⟩ :=
    stateAt_realizes_answer_prefix
      (chooseKey witnessPass) (fun index => bytes index ω)
      final pre.length hLength
  have hTake :
      ((runStateAt witnessPass
        (fun index => bytes index ω) final).answers).take pre.length =
        pre := by
    rw [hFinal, List.append_assoc,
      List.take_append_of_le_length (Nat.le_refl _)]
    simp
  have hStartAnswers :
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers = pre := by
    change (runStateAt witnessPass
      (fun index => bytes index ω) start).answers =
        ((runStateAt witnessPass
          (fun index => bytes index ω) final).answers).take pre.length at hPrefix
    rw [hTake] at hPrefix
    exact hPrefix
  have hLen : values.length = 80 := hComplete.1
  have hPass : allPass word values := hComplete.2.1
  have hAt0 := first_source_segment_sample_at bytes ω start final
    round trial word pre later values hOrder hStartAnswers
    (by simpa [pre] using hStart) hFinal hLen hPass 0 (by decide)
  refine ⟨trial, start, pre, later, hOrder, hAt0.1, hAt0.2.1,
    hStartAnswers, (by simpa [pre] using hStart), hFinal, ?_⟩
  intro k hk
  have hAt := (first_source_segment_sample_at bytes ω start final
    round trial word pre later values hOrder hStartAnswers
    (by simpa [pre] using hStart) hFinal hLen hPass k hk).2.2
  have hIndex : k < values.length := by omega
  simpa [sampleAt, List.getElem?_eq_getElem hIndex] using hAt

theorem second_origin_source_samples
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final round firstWord word : Nat)
    (firstValues values : List Nat)
    (hOrigin : SecondOrigin round firstWord firstValues word values
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers)
    (hComplete : CompleteWitnesses word values) :
    ∃ trial start : Nat, ∃ pre later : List (Option Nat),
      start ≤ final ∧ round < 256 ∧ trial < 2^17 ∧
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers = pre ∧
      loggedKeyAt pre =
        .second round firstWord firstValues (.witness trial word []) ∧
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          pre ++ values.map some ++ later ∧
      ∀ k < 80,
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256
          (runStateAt witnessPass
            (fun index => bytes index ω) (start + k)).cursor).1 =
            some (sampleAt values k) := by
  obtain ⟨trial, prior, later, hAnswers, hStart⟩ := hOrigin
  let pre : List (Option Nat) := prior ++ [some word]
  have hFinal :
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          pre ++ values.map some ++ later := by
    simpa [pre, List.append_assoc] using hAnswers
  have hLength : pre.length ≤
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers.length := by
    rw [hFinal]
    simp [List.length_append]
  obtain ⟨start, hOrder, hPrefix⟩ :=
    stateAt_realizes_answer_prefix
      (chooseKey witnessPass) (fun index => bytes index ω)
      final pre.length hLength
  have hTake :
      ((runStateAt witnessPass
        (fun index => bytes index ω) final).answers).take pre.length =
        pre := by
    rw [hFinal, List.append_assoc,
      List.take_append_of_le_length (Nat.le_refl _)]
    simp
  have hStartAnswers :
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers = pre := by
    change (runStateAt witnessPass
      (fun index => bytes index ω) start).answers =
        ((runStateAt witnessPass
          (fun index => bytes index ω) final).answers).take pre.length at hPrefix
    rw [hTake] at hPrefix
    exact hPrefix
  have hLen : values.length = 80 := hComplete.1
  have hPass : allPass word values := hComplete.2.1
  have hAt0 := second_source_segment_sample_at bytes ω start final
    round firstWord trial word firstValues pre later values hOrder
    hStartAnswers (by simpa [pre] using hStart)
    hFinal hLen hPass 0 (by decide)
  refine ⟨trial, start, pre, later, hOrder, hAt0.1, hAt0.2.1,
    hStartAnswers, (by simpa [pre] using hStart), hFinal, ?_⟩
  intro k hk
  have hAt := (second_source_segment_sample_at bytes ω start final
    round firstWord trial word firstValues pre later values hOrder
    hStartAnswers (by simpa [pre] using hStart)
    hFinal hLen hPass k hk).2.2
  have hIndex : k < values.length := by omega
  simpa [sampleAt, List.getElem?_eq_getElem hIndex] using hAt

/-- A reported key's first factor has eighty actual consecutive selected
source witness slots and reaches the second-prime phase at the last one. -/
theorem found_first_eighty_selected_slots
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          .found firstWord secondWord) :
    ∃ round : RoundIndex, ∃ trial : CandidateIndex,
      ∃ start : Nat, ∃ values : List Nat,
      CompleteWitnesses firstWord values ∧
      (∀ k : Fin 80, ∃ choice : SlotChoice,
        selectedSlot witnessPass bytes
          (Sum.inl (round, (⟨0, by decide⟩ : SideIndex),
            trial, ⟨k.val + 1, by omega⟩)) ω = some choice ∧
        choice.1.val = start + k.val ∧
        choice.2.1.val =
          (runStateAt witnessPass
            (fun index => bytes index ω) (start + k.val)).cursor ∧
        choice.2.2.toCallSpec =
          witnessSpec (candidateWord firstWord) ∧
        (sampleLoop (candidateWord firstWord - 3) 128
          (fun index => bytes index ω) 256 choice.2.1.val).1 =
            some (sampleAt values k.val) ∧
        witnessPass (candidateWord firstWord)
          (2 + sampleAt values k.val) = true) ∧
      loggedKeyAt
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + 80)).answers =
            .second round.val firstWord values (.candidate 0) := by
  let answers := (runStateAt witnessPass
    (fun index => bytes index ω) final).answers
  obtain ⟨round, firstValues, _, hOrigin, _, hComplete, _⟩ :=
    found_key_has_two_origins answers firstWord secondWord hFound
  obtain ⟨trial, start, _, _, _, hRound, hTrial,
    hStartAnswers, hStart, _, hSamples⟩ :=
    first_origin_source_samples bytes ω final round firstWord
      firstValues hOrigin hComplete
  have hStartSource : loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers =
          .first round (.witness trial firstWord []) := by
    rw [hStartAnswers]
    exact hStart
  have hPassSamples : ∀ k < 80,
      witnessPass (candidateWord firstWord)
        (2 + sampleAt firstValues k) = true := by
    intro k hk
    have hIndex : k < firstValues.length := by
      rw [hComplete.1]
      exact hk
    simpa [sampleAt, List.getElem?_eq_getElem hIndex] using
      hComplete.2.1 firstValues[k] (List.getElem_mem hIndex)
  have hSlots := first_run_selected_slots bytes ω start round trial
    firstWord (sampleAt firstValues) hStartSource hRound hTrial
    hSamples hPassSamples
  have hFinished := first_run_complete bytes ω start round trial
    firstWord (sampleAt firstValues) hStartSource hRound hTrial
    hSamples hPassSamples
  have hValuesAt := valuesAt_sampleAt_eq_self firstValues
  rw [hComplete.1] at hValuesAt
  refine ⟨⟨round, hRound⟩, ⟨trial, hTrial⟩,
    start, firstValues, hComplete, ?_, ?_⟩
  · intro k
    obtain ⟨choice, hSelected, hStep, hCursor, hSpec⟩ :=
      hSlots k.val k.isLt
    refine ⟨choice, hSelected, hStep, hCursor, hSpec, ?_,
      hPassSamples k.val k.isLt⟩
    rw [hCursor]
    exact hSamples k.val k.isLt
  · simpa [hValuesAt] using hFinished

/-- A reported key's second factor also has eighty actual consecutive
selected witness slots with the exact adaptive source cursors. -/
theorem found_second_eighty_selected_slots
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          .found firstWord secondWord) :
    ∃ round : RoundIndex, ∃ trial : CandidateIndex,
      ∃ start : Nat, ∃ firstValues values : List Nat,
      CompleteWitnesses firstWord firstValues ∧
      CompleteWitnesses secondWord values ∧
      (∀ k : Fin 80, ∃ choice : SlotChoice,
        selectedSlot witnessPass bytes
          (Sum.inl (round, (⟨1, by decide⟩ : SideIndex),
            trial, ⟨k.val + 1, by omega⟩)) ω = some choice ∧
        choice.1.val = start + k.val ∧
        choice.2.1.val =
          (runStateAt witnessPass
            (fun index => bytes index ω) (start + k.val)).cursor ∧
        choice.2.2.toCallSpec =
          witnessSpec (candidateWord secondWord) ∧
        (sampleLoop (candidateWord secondWord - 3) 128
          (fun index => bytes index ω) 256 choice.2.1.val).1 =
            some (sampleAt values k.val) ∧
        witnessPass (candidateWord secondWord)
          (2 + sampleAt values k.val) = true) ∧
      loggedKeyAt
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + 80)).answers =
            .recheckFirst round.val firstWord firstValues
              secondWord values 0 := by
  let answers := (runStateAt witnessPass
    (fun index => bytes index ω) final).answers
  obtain ⟨round, firstValues, values, _, hOrigin,
    hFirstComplete, hComplete⟩ :=
    found_key_has_two_origins answers firstWord secondWord hFound
  obtain ⟨trial, start, _, _, _, hRound, hTrial,
    hStartAnswers, hStart, _, hSamples⟩ :=
    second_origin_source_samples bytes ω final round firstWord
      secondWord firstValues values hOrigin hComplete
  have hStartSource : loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers =
          .second round firstWord firstValues
            (.witness trial secondWord []) := by
    rw [hStartAnswers]
    exact hStart
  have hPassSamples : ∀ k < 80,
      witnessPass (candidateWord secondWord)
        (2 + sampleAt values k) = true := by
    intro k hk
    have hIndex : k < values.length := by
      rw [hComplete.1]
      exact hk
    simpa [sampleAt, List.getElem?_eq_getElem hIndex] using
      hComplete.2.1 values[k] (List.getElem_mem hIndex)
  have hSlots := second_run_selected_slots bytes ω start round
    firstWord trial secondWord firstValues (sampleAt values)
    hStartSource hRound hTrial hSamples hPassSamples
  have hFinished := second_run_complete bytes ω start round
    firstWord trial secondWord firstValues (sampleAt values)
    hStartSource hRound hTrial hSamples hPassSamples
    (found_key_pairReady answers firstWord secondWord hFound)
  have hValuesAt := valuesAt_sampleAt_eq_self values
  rw [hComplete.1] at hValuesAt
  refine ⟨⟨round, hRound⟩, ⟨trial, hTrial⟩,
    start, firstValues, values,
    hFirstComplete, hComplete, ?_, ?_⟩
  · intro k
    obtain ⟨choice, hSelected, hStep, hCursor, hSpec⟩ :=
      hSlots k.val k.isLt
    refine ⟨choice, hSelected, hStep, hCursor, hSpec, ?_,
      hPassSamples k.val k.isLt⟩
    rw [hCursor]
    exact hSamples k.val k.isLt
  · simpa [hValuesAt] using hFinished

end Cryptopals.Rsa39ReportedWitnessRun
