import Rsa39KeyWitnessSlots

/-!
An actual 80-call source witness run, indexed by source steps. The hypotheses
name the bounded sampler's real result at each successive byte cursor; they
are not an independent or precomputed witness table. The theorem connects
all nonfinal answers and slots before the final phase transition.
-/

namespace Cryptopals.Rsa39WitnessRun

open Cryptopals.Rsa39KeyWitnessSlots
open Cryptopals.Rsa39KeyWitnessLog
open Cryptopals.Rsa39WitnessLog
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SlotSelector

def valuesAt (samples : Nat → Nat) : Nat → List Nat
  | 0 => []
  | k + 1 => valuesAt samples k ++ [samples k]

theorem valuesAt_length (samples : Nat → Nat) (k : Nat) :
    (valuesAt samples k).length = k := by
  induction k with
  | zero => rfl
  | succ k ih => simp [valuesAt, ih]

def sampleAt (values : List Nat) (k : Nat) : Nat :=
  (values[k]?).getD 0

theorem valuesAt_sampleAt_eq_take (values : List Nat) (k : Nat)
    (hk : k ≤ values.length) :
    valuesAt (sampleAt values) k = values.take k := by
  induction k with
  | zero => rfl
  | succ k ih =>
      have hk' : k ≤ values.length := by omega
      have hIndex : k < values.length := by omega
      rw [valuesAt, ih hk', List.take_succ_eq_append_getElem hIndex]
      simp [sampleAt, List.getElem?_eq_getElem hIndex]

theorem valuesAt_sampleAt_eq_self (values : List Nat) :
    valuesAt (sampleAt values) values.length = values := by
  simpa using valuesAt_sampleAt_eq_take values values.length
    (Nat.le_refl _)

/-- Any real tagged source call appends exactly its bounded-sampler answer;
the next cursor is the sampler's returned consumed-byte cursor. -/
theorem tagged_step_result
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps : Nat) (slot : CallSlot) (spec : CallSpec) (value : Nat)
    (hTag : tagKey witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps) =
        some (slot, spec))
    (hSample : (sampleLoop spec.bound spec.width
      (fun index => bytes index ω) 256
      (runStateAt witnessPass
        (fun index => bytes index ω) steps).cursor).1 = some value) :
    (runStateAt witnessPass
      (fun index => bytes index ω) (steps + 1)).answers =
        (runStateAt witnessPass
          (fun index => bytes index ω) steps).answers ++ [some value] ∧
    (runStateAt witnessPass
      (fun index => bytes index ω) (steps + 1)).cursor =
        (sampleLoop spec.bound spec.width
          (fun index => bytes index ω) 256
          (runStateAt witnessPass
            (fun index => bytes index ω) steps).cursor).2 := by
  let state := runStateAt witnessPass (fun index => bytes index ω) steps
  have hChoose : chooseKey witnessPass state = some spec := by
    simpa [chooseKey] using congrArg (Option.map Prod.snd) hTag
  have hSampleState : (sampleLoop spec.bound spec.width
      (fun index => bytes index ω) 256 state.cursor).1 = some value := by
    simpa only [state] using hSample
  constructor
  · change (advance (chooseKey witnessPass)
      (fun index => bytes index ω) state).answers =
        state.answers ++ [some value]
    simp [advance, hChoose, hSampleState]
  · change (advance (chooseKey witnessPass)
      (fun index => bytes index ω) state).cursor = _
    simp [advance, hChoose, state]

/-- Every source step in a passing first-prime run is the corresponding
logged prefix. The sample premise is evaluated at the actual cursor of that
step, so later addresses are adaptive. -/
theorem first_run_prefix
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (start round trial word : Nat) (samples : Nat → Nat)
    (hStart : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) start).answers =
        .first round (.witness trial word []))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hSample : ∀ k < 80,
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor).1 =
          some (samples k))
    (hPass : ∀ k < 80,
      witnessPass (candidateWord word) (2 + samples k) = true)
    (k : Nat) (hk : k < 80) :
    loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + k)).answers =
        .first round (.witness trial word (valuesAt samples k)) := by
  induction k with
  | zero => simpa [valuesAt] using hStart
  | succ k ih =>
      have hk' : k < 80 := by omega
      have hBefore := ih hk'
      have hNonfinal : (valuesAt samples k).length + 1 < 80 := by
        rw [valuesAt_length]
        omega
      have hAfter := (first_logged_witness_advance_values
        bytes ω (start + k) round trial word (samples k)
        (valuesAt samples k) hBefore hRound hTrial hNonfinal
        (hSample k hk') (hPass k hk')).1
      simpa [valuesAt, Nat.add_assoc] using hAfter

/-- The second-prime search has the same source-step and logged-prefix
correspondence while retaining the first factor's completed witness list. -/
theorem second_run_prefix
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (start round firstWord trial word : Nat)
    (firstValues : List Nat) (samples : Nat → Nat)
    (hStart : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) start).answers =
        .second round firstWord firstValues
          (.witness trial word []))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hSample : ∀ k < 80,
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor).1 =
          some (samples k))
    (hPass : ∀ k < 80,
      witnessPass (candidateWord word) (2 + samples k) = true)
    (k : Nat) (hk : k < 80) :
    loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + k)).answers =
        .second round firstWord firstValues
          (.witness trial word (valuesAt samples k)) := by
  induction k with
  | zero => simpa [valuesAt] using hStart
  | succ k ih =>
      have hk' : k < 80 := by omega
      have hBefore := ih hk'
      have hNonfinal : (valuesAt samples k).length + 1 < 80 := by
        rw [valuesAt_length]
        omega
      have hAfter := (second_logged_witness_advance_values
        bytes ω (start + k) round firstWord trial word (samples k)
        firstValues (valuesAt samples k) hBefore hRound hTrial
        hNonfinal (hSample k hk') (hPass k hk')).1
      simpa [valuesAt, Nat.add_assoc] using hAfter

/-- All eighty first-prime witness calls of a passing source run occupy
successive finite slots and successive source steps. Each selected slot's
cursor is the actual adaptive byte cursor at that step. -/
theorem first_run_selected_slots
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (start round trial word : Nat) (samples : Nat → Nat)
    (hStart : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) start).answers =
        .first round (.witness trial word []))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hSample : ∀ k < 80,
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor).1 =
          some (samples k))
    (hPass : ∀ k < 80,
      witnessPass (candidateWord word) (2 + samples k) = true)
    (k : Nat) (hk : k < 80) :
    ∃ choice : SlotChoice,
      selectedSlot witnessPass bytes
        (Sum.inl (⟨round, hRound⟩,
          (⟨0, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
          ⟨k + 1, by omega⟩)) ω = some choice ∧
      choice.1.val = start + k ∧
      choice.2.1.val =
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor ∧
      choice.2.2.toCallSpec = witnessSpec (candidateWord word) := by
  have hLive := first_run_prefix bytes ω start round trial word
    samples hStart hRound hTrial hSample hPass k hk
  obtain ⟨choice, _, hSelected, hStep, hCursor, _, _, hSpec⟩ :=
    first_live_witness_selected bytes ω (start + k) round trial word
      (valuesAt samples k) hLive hRound hTrial
  refine ⟨choice, ?_, hStep, hCursor, hSpec⟩
  simpa [valuesAt_length] using hSelected

/-- The same eighty-slot and cursor statement for the second-prime search. -/
theorem second_run_selected_slots
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (start round firstWord trial word : Nat)
    (firstValues : List Nat) (samples : Nat → Nat)
    (hStart : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) start).answers =
        .second round firstWord firstValues
          (.witness trial word []))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hSample : ∀ k < 80,
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor).1 =
          some (samples k))
    (hPass : ∀ k < 80,
      witnessPass (candidateWord word) (2 + samples k) = true)
    (k : Nat) (hk : k < 80) :
    ∃ choice : SlotChoice,
      selectedSlot witnessPass bytes
        (Sum.inl (⟨round, hRound⟩,
          (⟨1, by decide⟩ : SideIndex), ⟨trial, hTrial⟩,
          ⟨k + 1, by omega⟩)) ω = some choice ∧
      choice.1.val = start + k ∧
      choice.2.1.val =
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor ∧
      choice.2.2.toCallSpec = witnessSpec (candidateWord word) := by
  have hLive := second_run_prefix bytes ω start round firstWord trial
    word firstValues samples hStart hRound hTrial hSample hPass k hk
  obtain ⟨choice, _, hSelected, hStep, hCursor, _, _, hSpec⟩ :=
    second_live_witness_selected bytes ω (start + k) round firstWord
      trial word firstValues (valuesAt samples k) hLive hRound hTrial
  refine ⟨choice, ?_, hStep, hCursor, hSpec⟩
  simpa [valuesAt_length] using hSelected

/-- The eightieth real passing source witness completes the first prime
search and retains the exact list of all eighty sampled values. -/
theorem first_run_complete
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (start round trial word : Nat) (samples : Nat → Nat)
    (hStart : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) start).answers =
        .first round (.witness trial word []))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hSample : ∀ k < 80,
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor).1 =
          some (samples k))
    (hPass : ∀ k < 80,
      witnessPass (candidateWord word) (2 + samples k) = true) :
    loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + 80)).answers =
        .second round word (valuesAt samples 80) (.candidate 0) := by
  have hBefore := first_run_prefix bytes ω start round trial word
    samples hStart hRound hTrial hSample hPass 79 (by decide)
  have hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + 79)).answers =
        .first round (.witness trial word 79) := by
    have hErase := eraseKey_loggedAt
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + 79)).answers
    rw [hBefore] at hErase
    simpa [eraseKey, erase, valuesAt_length] using hErase.symm
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  let slot : CallSlot := .inl
    (⟨round, hRound⟩, (⟨0, by decide⟩ : SideIndex),
      ⟨trial, hTrial⟩, ⟨80, by decide⟩)
  have hTag : tagKey witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + 79)) =
        some (slot, witnessSpec (candidateWord word)) := by
    simp [slot, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial']
  have hResult := (tagged_step_result bytes ω (start + 79)
    slot (witnessSpec (candidateWord word)) (samples 79) hTag
    (by simpa [witnessSpec] using hSample 79 (by decide))).1
  have hNext : loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + 80)).answers =
        .second round word (valuesAt samples 80) (.candidate 0) := by
    have hStep : start + 79 + 1 = start + 80 := by omega
    rw [← hStep, hResult, loggedKeyAt_append_one, hBefore]
    simp [loggedKeyStep, loggedStep, valuesAt,
      hPass 79 (by decide)]
  exact hNext

/-- With a full-width distinct pair, the eightieth real passing witness
enters the first `FromPrimes` recheck with the exact second witness list. -/
theorem second_run_complete
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (start round firstWord trial word : Nat)
    (firstValues : List Nat) (samples : Nat → Nat)
    (hStart : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) start).answers =
        .second round firstWord firstValues
          (.witness trial word []))
    (hRound : round < 256) (hTrial : trial < 2^17)
    (hSample : ∀ k < 80,
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256
        (runStateAt witnessPass
          (fun index => bytes index ω) (start + k)).cursor).1 =
          some (samples k))
    (hPass : ∀ k < 80,
      witnessPass (candidateWord word) (2 + samples k) = true)
    (hPair : pairReady firstWord word = true) :
    loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + 80)).answers =
        .recheckFirst round firstWord firstValues
          word (valuesAt samples 80) 0 := by
  have hBefore := second_run_prefix bytes ω start round firstWord trial
    word firstValues samples hStart hRound hTrial hSample hPass
    79 (by decide)
  have hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + 79)).answers =
        .second round firstWord (.witness trial word 79) := by
    have hErase := eraseKey_loggedAt
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + 79)).answers
    rw [hBefore] at hErase
    simpa [eraseKey, erase, valuesAt_length] using hErase.symm
  have hTrial' : trial < 131072 := by
    simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
  let slot : CallSlot := .inl
    (⟨round, hRound⟩, (⟨1, by decide⟩ : SideIndex),
      ⟨trial, hTrial⟩, ⟨80, by decide⟩)
  have hTag : tagKey witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) (start + 79)) =
        some (slot, witnessSpec (candidateWord word)) := by
    simp [slot, tagKey, hPhase, callOfKeyPhase,
      primeCallOfPhase, hRound, hTrial']
  have hResult := (tagged_step_result bytes ω (start + 79)
    slot (witnessSpec (candidateWord word)) (samples 79) hTag
    (by simpa [witnessSpec] using hSample 79 (by decide))).1
  have hStep : start + 79 + 1 = start + 80 := by omega
  rw [← hStep, hResult, loggedKeyAt_append_one, hBefore]
  simp [loggedKeyStep, loggedStep, valuesAt, hPair,
    hPass 79 (by decide)]

end Cryptopals.Rsa39WitnessRun
