import Rsa39CandidatePrefixLaw
import Rsa39MillerRabinHost

/-!
The source prime search retains a certificate of each rejected candidate.
A screened rejection cannot be an eligible prime; neither can a rejection
by a successfully sampled in-range Miller–Rabin witness. Aborts are terminal
and are not recorded as clean candidate misses.
-/

namespace Cryptopals.Rsa39PrimeSearchProgress

open Cryptopals.Rsa39CandidatePrefixEvent
open Cryptopals.Rsa39CandidateOutputLaw
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39MillerRabinHost
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39ScheduledTrace

set_option exponentiation.threshold 1000000
set_option maxRecDepth 10000

def DrawRecord {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (round : RoundIndex) (side : SideIndex) (trial : CandidateIndex) (word : Nat) : Prop :=
  ∃ choice : SlotChoice, selectedDraw bytes round side trial ω = some choice ∧
    (sampleLoop (2^1024) 129 (fun index => bytes index ω) 256 choice.2.1.val).1 = some word

theorem drawRecord_of_source_tag
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (round : RoundIndex) (side : SideIndex) (trial : CandidateIndex) (word : Nat)
    (hTag : tagKey witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps) =
        some (.inl (round, side, trial, ⟨0, by decide⟩), candidateSpec))
    (hSome : (sampleLoop (2^1024) 129 (fun index => bytes index ω) 256
      (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 = some word) :
    DrawRecord bytes ω round side trial word := by
  obtain ⟨choice, hSelected, _, hCursor, hSpec⟩ := selectedSlot_of_tag
    witnessPass bytes (.inl (round, side, trial, ⟨0, by decide⟩)) ω steps candidateSpec hTag
  refine ⟨choice, (selectedDraw_eq_some_iff bytes round side trial ω choice).mpr
    ⟨hSelected, hSpec⟩, ?_⟩
  rw [hCursor]
  exact hSome

theorem core_mem_eligible (word : Nat) (hCore : coreOfWord word ∈ primeCores) :
    Nat.Prime (candidateWord word) ∧ candidateWord word % 3 = 2 := by
  have hEligible := (Finset.mem_filter.mp hCore).2
  exact hEligible

theorem screened_rejection_not_eligible (word : Nat)
    (hReject : candidateScreen (candidateWord word) ≠ true) :
    coreOfWord word ∉ primeCores := by
  intro hCore
  have hEligible := core_mem_eligible word hCore
  exact hReject (eligible_prime_passes_screen word hEligible.1 hEligible.2)

theorem witness_rejection_not_eligible (word value : Nat)
    (hRange : value < candidateWord word - 3)
    (hReject : witnessAccepted witnessPass (candidateWord word) (some value) ≠ true) :
    coreOfWord word ∉ primeCores := by
  intro hCore
  exact hReject (prime_sample_always_accepted word ⟨value, hRange⟩ (core_mem_eligible word hCore).1)

theorem drawRecord_not_eligible_missed
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (round : RoundIndex) (side : SideIndex) (trial : CandidateIndex) (word : Nat)
    (hDraw : DrawRecord bytes ω round side trial word) (hNot : coreOfWord word ∉ primeCores) :
    MissedDraw bytes round side trial ω := by
  obtain ⟨choice, hSelected, hSome⟩ := hDraw
  exact ⟨choice, hSelected, word, hSome, hNot⟩

def PrimeProgress {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (round : RoundIndex) (side : SideIndex) : PrimePhase → Prop
  | .candidate trial => MissedPrefix bytes round side trial ω
  | .witness trial word _ => ∃ hTrial : trial < 2^17,
      MissedPrefix bytes round side trial ω ∧ DrawRecord bytes ω round side ⟨trial, hTrial⟩ word
  | _ => True

theorem primeProgress_after_source_call
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (round : RoundIndex) (side : SideIndex) (phase : PrimePhase) (call : PrimeCall)
    (hCall : primeCallOfPhase phase = some call)
    (hTag : tagKey witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps) =
        some (.inl (round, side, call.1, call.2.1), call.2.2))
    (hProgress : PrimeProgress bytes ω round side phase) :
    PrimeProgress bytes ω round side (primePhaseStep witnessPass phase
      (sampleLoop call.2.2.bound call.2.2.width (fun index => bytes index ω) 256
        (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1) := by
  cases phase with
  | candidate trial =>
      simp only [primeCallOfPhase] at hCall
      split_ifs at hCall with hTrial
      · cases hCall
        change PrimeProgress bytes ω round side (primePhaseStep witnessPass (.candidate trial)
          (sampleLoop (2^1024) 129 (fun index => bytes index ω) 256
            (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1)
        cases hResult : (sampleLoop (2^1024) 129 (fun index => bytes index ω) 256
            (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 with
        | none => trivial
        | some word =>
            have hDraw := drawRecord_of_source_tag bytes ω steps round side ⟨trial, hTrial⟩ word hTag hResult
            by_cases hScreen : candidateScreen (candidateWord word) = true
            · simpa only [primePhaseStep, hScreen, ite_true, PrimeProgress] using
                (show ∃ h : trial < 2^17, MissedPrefix bytes round side trial ω ∧
                  DrawRecord bytes ω round side ⟨trial, h⟩ word from ⟨hTrial, hProgress, hDraw⟩)
            · have hMiss := drawRecord_not_eligible_missed bytes ω round side ⟨trial, hTrial⟩ word
                hDraw (screened_rejection_not_eligible word hScreen)
              have hNext := (missedPrefix_succ bytes round side trial hTrial ω).mpr ⟨hProgress, hMiss⟩
              simpa only [primePhaseStep, hScreen, reduceCtorEq, ite_false, PrimeProgress] using hNext
  | witness trial word passed =>
      simp only [primeCallOfPhase] at hCall
      split_ifs at hCall with hTrial hPassed
      · cases hCall
        change PrimeProgress bytes ω round side (primePhaseStep witnessPass (.witness trial word passed)
          (sampleLoop (candidateWord word - 3) 128 (fun index => bytes index ω) 256
            (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1)
        cases hResult : (sampleLoop (candidateWord word - 3) 128 (fun index => bytes index ω) 256
            (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 with
        | none => trivial
        | some value =>
            obtain ⟨hOldTrial, hPrefix, hDraw⟩ := hProgress
            by_cases hPass : witnessAccepted witnessPass (candidateWord word) (some value) = true
            · by_cases hFinal : passed + 1 = 80
              · simp only [primePhaseStep, hPass, hFinal, ite_true, PrimeProgress]
              · simpa only [primePhaseStep, hPass, hFinal, ite_true, ite_false, PrimeProgress] using
                  (show ∃ h : trial < 2^17, MissedPrefix bytes round side trial ω ∧
                    DrawRecord bytes ω round side ⟨trial, h⟩ word from ⟨hOldTrial, hPrefix, hDraw⟩)
            · have hRange := sampleLoop_some_lt (candidateWord word - 3) 128 256
                (runStateAt witnessPass (fun index => bytes index ω) steps).cursor value
                (fun index => bytes index ω) hResult
              have hMiss := drawRecord_not_eligible_missed bytes ω round side ⟨trial, hOldTrial⟩ word
                hDraw (witness_rejection_not_eligible word value hRange hPass)
              have hNext := (missedPrefix_succ bytes round side trial hOldTrial ω).mpr ⟨hPrefix, hMiss⟩
              simpa only [primePhaseStep, hPass, reduceCtorEq, ite_false, PrimeProgress] using hNext
  | found word => simp [primeCallOfPhase] at hCall
  | aborted => simp [primeCallOfPhase] at hCall

end Cryptopals.Rsa39PrimeSearchProgress
