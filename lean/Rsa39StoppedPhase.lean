import Rsa39PhaseShape
import Rsa39PrimeCapCoverage
import Rsa39PairCapCoverage

/-!
Every stopped source phase is an outer terminal or a real prime/pair cap.
Live witness and recheck counter overflow is excluded by the controller
invariant, and a live witness's candidate index is retained by KeyProgress.
-/

namespace Cryptopals.Rsa39StoppedPhase

open Cryptopals.Rsa39PhaseShape
open Cryptopals.Rsa39PrimeSearchProgress
open Cryptopals.Rsa39KeySearchProgress
open Cryptopals.Rsa39PrimeCapCoverage
open Cryptopals.Rsa39PairCapCoverage
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39ExecutionOrder

set_option exponentiation.threshold 1000000
set_option maxRecDepth 10000

private theorem stopped_prime_cap {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (ω : Ω) (round : RoundIndex) (side : SideIndex) (prime : PrimePhase)
    (hShape : PrimeCounterShape prime) (hProgress : PrimeProgress bytes ω round side prime)
    (hStop : primeCallOfPhase prime = none) :
    ∃ trial : Nat, prime = .candidate trial ∧ 2^17 ≤ trial := by
  cases prime with
  | candidate trial =>
      refine ⟨trial, rfl, ?_⟩
      by_contra hCap
      have hTrial : trial < 2^17 := by omega
      simp only [primeCallOfPhase, dite_eq_left hTrial, reduceCtorEq] at hStop
  | witness trial word passed =>
      obtain ⟨hTrial, _⟩ := hProgress
      change passed < 80 at hShape
      simp only [primeCallOfPhase, dite_eq_left hTrial, dite_eq_left hShape, reduceCtorEq] at hStop
  | found word => exact False.elim hShape
  | aborted => exact False.elim hShape

theorem stopped_phase_cases {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (phase : KeyPhase) (hShape : KeyCounterShape phase)
    (hProgress : KeyProgress bytes ω phase) (hStop : callOfKeyPhase phase = none) :
    (∃ firstWord secondWord, phase = .found firstWord secondWord) ∨
      phase = .aborted ∨ PrimeCapPhase phase ∨ PairCapPhase phase := by
  cases phase with
  | first round prime =>
      by_cases hRound : round < 256
      · have hPrimeStop : primeCallOfPhase prime = none := by
          simpa only [callOfKeyPhase, dite_eq_left hRound, Option.map_eq_none_iff] using hStop
        have hPrimeProgress : PrimeProgress bytes ω ⟨round, hRound⟩ ⟨0, by decide⟩ prime := by
          simpa only [KeyProgress, dite_eq_left hRound] using hProgress
        obtain ⟨trial, rfl, hCap⟩ := stopped_prime_cap bytes ω _ _ prime hShape hPrimeProgress hPrimeStop
        exact Or.inr (Or.inr (Or.inl ⟨hRound, hCap⟩))
      · exact Or.inr (Or.inr (Or.inr (by change 256 ≤ round; omega)))
  | second round firstWord prime =>
      by_cases hRound : round < 256
      · have hPrimeStop : primeCallOfPhase prime = none := by
          simpa only [callOfKeyPhase, dite_eq_left hRound, Option.map_eq_none_iff] using hStop
        have hPrimeProgress : PrimeProgress bytes ω ⟨round, hRound⟩ ⟨1, by decide⟩ prime := by
          simpa only [KeyProgress, dite_eq_left hRound] using hProgress
        obtain ⟨trial, rfl, hCap⟩ := stopped_prime_cap bytes ω _ _ prime hShape hPrimeProgress hPrimeStop
        exact Or.inr (Or.inr (Or.inl ⟨hRound, hCap⟩))
      · exact Or.inr (Or.inr (Or.inr (by change 256 ≤ round; omega)))
  | recheckFirst round firstWord secondWord used =>
      by_cases hRound : round < 256
      · change used < 80 at hShape
        simp [callOfKeyPhase, hRound, hShape] at hStop
      · exact Or.inr (Or.inr (Or.inr (by change 256 ≤ round; omega)))
  | recheckSecond round firstWord secondWord used =>
      by_cases hRound : round < 256
      · change used < 80 at hShape
        simp [callOfKeyPhase, hRound, hShape] at hStop
      · exact Or.inr (Or.inr (Or.inr (by change 256 ≤ round; omega)))
  | found firstWord secondWord => exact Or.inl ⟨firstWord, secondWord, rfl⟩
  | aborted => exact Or.inr (Or.inl rfl)

theorem source_stopped_cases {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps : Nat) (hBudget : 2^34 ≤ steps) :
    (∃ firstWord secondWord, keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .found firstWord secondWord) ∨
    keyPhaseAt witnessPass (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
      .aborted ∨ EverPrimeCap bytes ω ∨ EverPairCap bytes ω := by
  have hStop := no_key_call_after_budget witnessPass (fun index => bytes index ω)
    sourceStart steps hBudget
  have hCases := stopped_phase_cases bytes ω _
    (keyCounterShape_keyPhaseAt witnessPass _)
    (keyProgress_runStateAt bytes ω steps) hStop
  rcases hCases with hFound | hAbort | hPrime | hPair
  · exact Or.inl hFound
  · exact Or.inr (Or.inl hAbort)
  · exact Or.inr (Or.inr (Or.inl ⟨steps, hPrime⟩))
  · exact Or.inr (Or.inr (Or.inr ⟨steps, hPair⟩))

end Cryptopals.Rsa39StoppedPhase
