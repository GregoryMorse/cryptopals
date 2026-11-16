import Rsa39PairRetryOutcome

/-!
If no source candidate has an actual composite eighty-witness run, every
completed pair retry extends the certified rejected-hit history. The proof
uses the actual adaptive byte interpreter and includes every abort/recheck
branch. The no-composite condition is used for deterministic coverage only,
not as a conditioning assumption in a probability law.
-/

namespace Cryptopals.Rsa39PairSearchProgress

open Cryptopals.Rsa39PairRetryOutcome
open Cryptopals.Rsa39CompositeRun
open Cryptopals.Rsa39PairHistoryEvent
open Cryptopals.Rsa39CertifiedBadPairs
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39ExecutionOrder

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def PairProgress {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) : KeyPhase → Prop
  | .first round _ => BadHitPrefix bytes certifiedBadPairs round ω
  | .second round _ _ => BadHitPrefix bytes certifiedBadPairs round ω
  | .recheckFirst round _ _ _ => BadHitPrefix bytes certifiedBadPairs round ω
  | .recheckSecond round _ _ _ => BadHitPrefix bytes certifiedBadPairs round ω
  | _ => True

theorem pairProgress_advance
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (hClean : ¬EverCompositeRun bytes ω)
    (hProgress : PairProgress bytes ω (keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers)) :
    PairProgress bytes ω (keyPhaseAt witnessPass
      (advance (chooseKey witnessPass) (fun index => bytes index ω)
        (runStateAt witnessPass (fun index => bytes index ω) steps)).answers) := by
  let state := runStateAt witnessPass (fun index => bytes index ω) steps
  change PairProgress bytes ω (keyPhaseAt witnessPass state.answers) at hProgress
  change PairProgress bytes ω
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
          rw [hPhase] at hProgress
          cases hNext : primePhaseStep witnessPass prime
              (sampleLoop call.2.bound call.2.width (fun index => bytes index ω) 256 state.cursor).1 with
          | candidate trial => simpa only [keyPhaseStep, hNext, PairProgress] using hProgress
          | witness trial word passed => simpa only [keyPhaseStep, hNext, PairProgress] using hProgress
          | found word => simpa only [keyPhaseStep, hNext, PairProgress] using hProgress
          | aborted => simp only [keyPhaseStep, hNext, PairProgress]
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
                have hSpec : call.2 = primeCall.2.2 := (congrArg Prod.snd hEq).symm
                rw [hSpec]
                cases hNext : primePhaseStep witnessPass prime
                    (sampleLoop primeCall.2.2.bound primeCall.2.2.width
                      (fun index => bytes index ω) 256 state.cursor).1 with
                | candidate trial => simpa only [keyPhaseStep, hNext, PairProgress] using hProgress
                | witness trial word passed => simpa only [keyPhaseStep, hNext, PairProgress] using hProgress
                | found word =>
                    by_cases hPair : pairReady firstWord word = true
                    · simpa only [keyPhaseStep, hNext, hPair, ite_true, PairProgress] using hProgress
                    · have hOutcome := called_second_found_rejection_outcome bytes ω steps ⟨round, hRound⟩
                        firstWord word prime primeCall hPhase hPrimeCall hNext hPair
                      have hBad : ω ∈ BadHitPairOn bytes ⟨round, hRound⟩ certifiedBadPairs Set.univ := by
                        rcases hOutcome with hBad | hComposite
                        · exact hBad
                        · exact False.elim (hClean hComposite)
                      have hHistory := (badHitPrefix_succ bytes certifiedBadPairs round hRound ω).mpr
                        ⟨hProgress, hBad⟩
                      simpa only [keyPhaseStep, hNext, hPair, reduceCtorEq, ite_false, PairProgress] using hHistory
                | aborted => simp only [keyPhaseStep, hNext, PairProgress]
          · simp [callOfKeyPhase, hRound] at hCall
      | recheckFirst round firstWord secondWord used =>
          rw [hPhase] at hProgress
          cases (sampleLoop call.2.bound call.2.width (fun index => bytes index ω) 256 state.cursor).1 with
          | none => trivial
          | some value =>
              simp only [keyPhaseStep]
              split_ifs <;> trivial
      | recheckSecond round firstWord secondWord used =>
          rw [hPhase] at hProgress
          cases (sampleLoop call.2.bound call.2.width (fun index => bytes index ω) 256 state.cursor).1 with
          | none => trivial
          | some value =>
              simp only [keyPhaseStep]
              split_ifs <;> trivial
      | found firstWord secondWord => trivial
      | aborted => trivial

theorem pairProgress_runStateAt
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (hClean : ¬EverCompositeRun bytes ω) :
    PairProgress bytes ω (keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers) := by
  induction steps with
  | zero => simp [runStateAt, stateAt, sourceStart, keyPhaseAt, PairProgress, BadHitPrefix]
  | succ steps ih => exact pairProgress_advance bytes ω steps hClean ih

end Cryptopals.Rsa39PairSearchProgress
