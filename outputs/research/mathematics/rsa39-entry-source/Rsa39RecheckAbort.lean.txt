import Rsa39AcceptedComposite
import Rsa39RecheckComposite

/-!
Actual source recheck aborts are either sampler exhaustion or evidence of
an earlier accepted composite. The byte interpreter, rather than an abstract
answer sequence, determines both the recheck result and its range.
-/

namespace Cryptopals.Rsa39RecheckAbort

open Cryptopals.Rsa39AcceptedComposite
open Cryptopals.Rsa39RecheckComposite
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39ExecutionOrder
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace

def SamplerNoneAt (bytes : Nat → Fin 256) (state : RunState) : Prop :=
  ∃ slot spec, tagKey witnessPass state = some (slot, spec) ∧
    (sampleLoop spec.bound spec.width bytes 256 state.cursor).1 = none

theorem first_recheck_advance_abort
    (bytes : Nat → Fin 256) (state : RunState)
    (round firstWord secondWord used : Nat)
    (hPhase : keyPhaseAt witnessPass state.answers =
      .recheckFirst round firstWord secondWord used)
    (hAbort : keyPhaseAt witnessPass
      (advance (chooseKey witnessPass) bytes state).answers = .aborted) :
    SamplerNoneAt bytes state ∨ ¬Nat.Prime (candidateWord firstWord) := by
  cases hTag : tagKey witnessPass state with
  | none =>
      have hChoose : chooseKey witnessPass state = none := by
        simp [chooseKey, hTag]
      simp [advance, hChoose, hPhase] at hAbort
  | some call =>
      have hSpec : call.2 = witnessSpec (candidateWord firstWord) := by
        simp only [tagKey, hPhase, callOfKeyPhase] at hTag
        split_ifs at hTag; simp_all
        exact (congrArg Prod.snd hTag).symm
      have hChoose : chooseKey witnessPass state = some call.2 := by
        simp [chooseKey, hTag]
      cases hSample : (sampleLoop call.2.bound call.2.width
          bytes 256 state.cursor).1 with
      | none => exact Or.inl ⟨call.1, call.2, hTag, hSample⟩
      | some value =>
          have hRange := sampleLoop_some_lt call.2.bound call.2.width
            256 state.cursor value bytes hSample
          rw [hSpec] at hRange
          have hStep : keyPhaseStep witnessPass
              (.recheckFirst round firstWord secondWord used)
              (some value) = .aborted := by
            simpa only [advance, hChoose, keyPhaseAt_append,
              hPhase, hSample] using hAbort
          exact Or.inr (recheckFirst_some_abort_implies_composite
            round firstWord secondWord used value hRange hStep)

theorem second_recheck_advance_abort
    (bytes : Nat → Fin 256) (state : RunState)
    (round firstWord secondWord used : Nat)
    (hPhase : keyPhaseAt witnessPass state.answers =
      .recheckSecond round firstWord secondWord used)
    (hAbort : keyPhaseAt witnessPass
      (advance (chooseKey witnessPass) bytes state).answers = .aborted) :
    SamplerNoneAt bytes state ∨ ¬Nat.Prime (candidateWord secondWord) := by
  cases hTag : tagKey witnessPass state with
  | none =>
      have hChoose : chooseKey witnessPass state = none := by
        simp [chooseKey, hTag]
      simp [advance, hChoose, hPhase] at hAbort
  | some call =>
      have hSpec : call.2 = witnessSpec (candidateWord secondWord) := by
        simp only [tagKey, hPhase, callOfKeyPhase] at hTag
        split_ifs at hTag; simp_all
        exact (congrArg Prod.snd hTag).symm
      have hChoose : chooseKey witnessPass state = some call.2 := by
        simp [chooseKey, hTag]
      cases hSample : (sampleLoop call.2.bound call.2.width
          bytes 256 state.cursor).1 with
      | none => exact Or.inl ⟨call.1, call.2, hTag, hSample⟩
      | some value =>
          have hRange := sampleLoop_some_lt call.2.bound call.2.width
            256 state.cursor value bytes hSample
          rw [hSpec] at hRange
          have hStep : keyPhaseStep witnessPass
              (.recheckSecond round firstWord secondWord used)
              (some value) = .aborted := by
            simpa only [advance, hChoose, keyPhaseAt_append,
              hPhase, hSample] using hAbort
          exact Or.inr (recheckSecond_some_abort_implies_composite
            round firstWord secondWord used value hRange hStep)

theorem source_sampler_none_observed
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (hNone : SamplerNoneAt (fun index => bytes index ω)
      (runStateAt witnessPass (fun index => bytes index ω) steps)) :
    observedSamplerFault witnessPass bytes ω := by
  obtain ⟨slot, spec, hTag, hSample⟩ := hNone
  have hSteps : steps < 2^34 := by
    by_contra hLate
    have hStopped := no_key_call_after_budget witnessPass
      (fun index => bytes index ω) sourceStart steps (by omega)
    change tagKey witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps) = none at hStopped
    rw [hStopped] at hTag
    cases hTag
  exact ⟨slot, steps, hSteps, spec, hTag, hSample⟩

def IsRecheck (phase : KeyPhase) : Prop :=
  ∃ round firstWord secondWord used,
    phase = .recheckFirst round firstWord secondWord used ∨
    phase = .recheckSecond round firstWord secondWord used

def EverRecheckAbort {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  ∃ steps : Nat,
    IsRecheck (keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers) ∧
    keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) (steps + 1)).answers =
        .aborted

theorem recheck_abort_covered
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (hAbort : EverRecheckAbort bytes ω) :
    EverAcceptedComposite bytes ω ∨ observedSamplerFault witnessPass bytes ω := by
  obtain ⟨steps, ⟨round, firstWord, secondWord, used, hPhase⟩, hNext⟩ := hAbort
  change keyPhaseAt witnessPass
    (advance (chooseKey witnessPass) (fun index => bytes index ω)
      (runStateAt witnessPass (fun index => bytes index ω) steps)).answers =
        .aborted at hNext
  rcases hPhase with hFirst | hSecond
  · rcases first_recheck_advance_abort (fun index => bytes index ω) _
        round firstWord secondWord used hFirst hNext with hNone | hComposite
    · exact Or.inr (source_sampler_none_observed bytes ω steps hNone)
    · exact Or.inl ⟨steps, firstWord, by simp [hFirst, AcceptedFactor], hComposite⟩
  · rcases second_recheck_advance_abort (fun index => bytes index ω) _
        round firstWord secondWord used hSecond hNext with hNone | hComposite
    · exact Or.inr (source_sampler_none_observed bytes ω steps hNone)
    · exact Or.inl ⟨steps, secondWord, by simp [hSecond, AcceptedFactor], hComposite⟩

end Cryptopals.Rsa39RecheckAbort
