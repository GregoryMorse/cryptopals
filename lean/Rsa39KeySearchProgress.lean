import Rsa39PrimeSearchProgress

/-!
The rejected-candidate certificate is preserved by the complete source key
controller, including first/second searches, abandoned pairs and rechecks.
The invariant is proved on the actual adaptive byte interpreter.
-/

namespace Cryptopals.Rsa39KeySearchProgress

open Cryptopals.Rsa39PrimeSearchProgress
open Cryptopals.Rsa39CandidatePrefixEvent
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39ExecutionOrder

set_option exponentiation.threshold 1000000
set_option maxRecDepth 10000

def KeyProgress {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) : KeyPhase → Prop
  | .first round prime => if hRound : round < 256 then
      PrimeProgress bytes ω ⟨round, hRound⟩ ⟨0, by decide⟩ prime else True
  | .second round _ prime => if hRound : round < 256 then
      PrimeProgress bytes ω ⟨round, hRound⟩ ⟨1, by decide⟩ prime else True
  | _ => True

theorem first_step_progress
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (round : Nat) (hRound : round < 256) (prime : PrimePhase) (result : Option Nat)
    (hProgress : PrimeProgress bytes ω ⟨round, hRound⟩ ⟨0, by decide⟩
      (primePhaseStep witnessPass prime result)) :
    KeyProgress bytes ω (keyPhaseStep witnessPass (.first round prime) result) := by
  cases hNext : primePhaseStep witnessPass prime result with
  | candidate trial => simpa only [keyPhaseStep, hNext, KeyProgress, dite_eq_left hRound] using hProgress
  | witness trial word passed =>
      simpa only [keyPhaseStep, hNext, KeyProgress, dite_eq_left hRound] using hProgress
  | found word => simp [keyPhaseStep, hNext, KeyProgress, PrimeProgress, MissedPrefix]
  | aborted => simp [keyPhaseStep, hNext, KeyProgress]

theorem second_step_progress
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (round firstWord : Nat) (hRound : round < 256) (prime : PrimePhase) (result : Option Nat)
    (hProgress : PrimeProgress bytes ω ⟨round, hRound⟩ ⟨1, by decide⟩
      (primePhaseStep witnessPass prime result)) :
    KeyProgress bytes ω (keyPhaseStep witnessPass (.second round firstWord prime) result) := by
  cases hNext : primePhaseStep witnessPass prime result with
  | candidate trial => simpa only [keyPhaseStep, hNext, KeyProgress, dite_eq_left hRound] using hProgress
  | witness trial word passed =>
      simpa only [keyPhaseStep, hNext, KeyProgress, dite_eq_left hRound] using hProgress
  | found word =>
      simp only [keyPhaseStep, hNext]
      split_ifs <;> simp [KeyProgress, PrimeProgress, MissedPrefix]
  | aborted => simp [keyPhaseStep, hNext, KeyProgress]

theorem keyProgress_advance
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (hProgress : KeyProgress bytes ω (keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers)) :
    KeyProgress bytes ω (keyPhaseAt witnessPass
      (advance (chooseKey witnessPass) (fun index => bytes index ω)
        (runStateAt witnessPass (fun index => bytes index ω) steps)).answers) := by
  let state := runStateAt witnessPass (fun index => bytes index ω) steps
  change KeyProgress bytes ω (keyPhaseAt witnessPass state.answers) at hProgress
  change KeyProgress bytes ω
    (keyPhaseAt witnessPass (advance (chooseKey witnessPass) (fun index => bytes index ω) state).answers)
  cases hTag : tagKey witnessPass state with
  | none =>
      have hChoose : chooseKey witnessPass state = none := by simp [chooseKey, hTag]
      simpa only [advance, hChoose] using hProgress
  | some call =>
      have hChoose : chooseKey witnessPass state = some call.2 := by simp [chooseKey, hTag]
      have hCall : callOfKeyPhase (keyPhaseAt witnessPass state.answers) = some call := hTag
      simp only [advance, hChoose, keyPhaseAt_append]
      cases hPhase : keyPhaseAt witnessPass state.answers with
      | first round prime =>
          rw [hPhase] at hCall hProgress
          by_cases hRound : round < 256
          · simp only [callOfKeyPhase, dite_eq_left hRound] at hCall
            cases hPrimeCall : primeCallOfPhase prime with
            | none => simp [hPrimeCall] at hCall
            | some primeCall =>
                have hEq : (.inl (⟨round, hRound⟩, (⟨0, by decide⟩ : SideIndex),
                    primeCall.1, primeCall.2.1), primeCall.2.2) = call := by
                  simpa only [hPrimeCall, Option.map_some, Option.some.injEq] using hCall
                have hTag' : tagKey witnessPass state =
                    some (.inl (⟨round, hRound⟩, (⟨0, by decide⟩ : SideIndex),
                      primeCall.1, primeCall.2.1), primeCall.2.2) :=
                  hTag.trans (congrArg some hEq.symm)
                have hSpec : call.2 = primeCall.2.2 := (congrArg Prod.snd hEq).symm
                have hPrimeProgress := primeProgress_after_source_call bytes ω steps ⟨round, hRound⟩
                  ⟨0, by decide⟩ prime primeCall hPrimeCall hTag'
                  (by simpa only [KeyProgress, dite_eq_left hRound] using hProgress)
                rw [hSpec]
                exact first_step_progress bytes ω round hRound prime _ hPrimeProgress
          · simp [callOfKeyPhase, hRound] at hCall
      | second round firstWord prime =>
          rw [hPhase] at hCall hProgress
          by_cases hRound : round < 256
          · simp only [callOfKeyPhase, dite_eq_left hRound] at hCall
            cases hPrimeCall : primeCallOfPhase prime with
            | none => simp [hPrimeCall] at hCall
            | some primeCall =>
                have hEq : (.inl (⟨round, hRound⟩, (⟨1, by decide⟩ : SideIndex),
                    primeCall.1, primeCall.2.1), primeCall.2.2) = call := by
                  simpa only [hPrimeCall, Option.map_some, Option.some.injEq] using hCall
                have hTag' : tagKey witnessPass state =
                    some (.inl (⟨round, hRound⟩, (⟨1, by decide⟩ : SideIndex),
                      primeCall.1, primeCall.2.1), primeCall.2.2) :=
                  hTag.trans (congrArg some hEq.symm)
                have hSpec : call.2 = primeCall.2.2 := (congrArg Prod.snd hEq).symm
                have hPrimeProgress := primeProgress_after_source_call bytes ω steps ⟨round, hRound⟩
                  ⟨1, by decide⟩ prime primeCall hPrimeCall hTag'
                  (by simpa only [KeyProgress, dite_eq_left hRound] using hProgress)
                rw [hSpec]
                exact second_step_progress bytes ω round firstWord hRound prime _ hPrimeProgress
          · simp [callOfKeyPhase, hRound] at hCall
      | recheckFirst round firstWord secondWord used =>
          cases (sampleLoop call.2.bound call.2.width (fun index => bytes index ω) 256 state.cursor).1 with
          | none => trivial
          | some value => simp only [keyPhaseStep]; split_ifs <;> trivial
      | recheckSecond round firstWord secondWord used =>
          cases (sampleLoop call.2.bound call.2.width (fun index => bytes index ω) 256 state.cursor).1 with
          | none => trivial
          | some value => simp only [keyPhaseStep]; split_ifs <;> trivial
      | found firstWord secondWord => trivial
      | aborted => trivial

theorem keyProgress_runStateAt
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat) :
    KeyProgress bytes ω (keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers) := by
  induction steps with
  | zero => simp [runStateAt, stateAt, sourceStart, keyPhaseAt, KeyProgress, PrimeProgress, MissedPrefix]
  | succ steps ih => exact keyProgress_advance bytes ω steps ih

end Cryptopals.Rsa39KeySearchProgress
