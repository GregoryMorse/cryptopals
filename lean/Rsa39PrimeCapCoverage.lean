import Rsa39KeySearchProgress

/-!
Source prime-search cap exhaustion is covered by a complete missed-prime
prefix, for both searches in every pair round and at every observation step.
Sampler aborts remain separate terminal events; no independence between
whole searches or preallocated latent witness tables is assumed.
-/

namespace Cryptopals.Rsa39PrimeCapCoverage

open Cryptopals.Rsa39KeySearchProgress
open Cryptopals.Rsa39PrimeSearchProgress
open Cryptopals.Rsa39CandidatePrefixEvent
open Cryptopals.Rsa39CandidatePrefixLaw
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

def PrimeCapPhase : KeyPhase → Prop
  | .first round (.candidate trial) => round < 256 ∧ 2^17 ≤ trial
  | .second round _ (.candidate trial) => round < 256 ∧ 2^17 ≤ trial
  | _ => False

theorem primeCapPhase_full_missed
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (phase : KeyPhase)
    (hProgress : KeyProgress bytes ω phase) (hCap : PrimeCapPhase phase) :
    AnyFullMissedSearch bytes ω := by
  cases phase with
  | first round prime =>
      cases prime with
      | candidate trial =>
          obtain ⟨hRound, hCap⟩ := hCap
          have hPrefix : MissedPrefix bytes ⟨round, hRound⟩ ⟨0, by decide⟩ trial ω := by
            simpa only [KeyProgress, dite_eq_left hRound, PrimeProgress] using hProgress
          refine ⟨⟨round, hRound⟩, ⟨0, by decide⟩, ?_⟩
          intro candidate hLess
          exact hPrefix candidate (lt_of_lt_of_le hLess hCap)
      | witness trial word passed => exact False.elim hCap
      | found word => exact False.elim hCap
      | aborted => exact False.elim hCap
  | second round firstWord prime =>
      cases prime with
      | candidate trial =>
          obtain ⟨hRound, hCap⟩ := hCap
          have hPrefix : MissedPrefix bytes ⟨round, hRound⟩ ⟨1, by decide⟩ trial ω := by
            simpa only [KeyProgress, dite_eq_left hRound, PrimeProgress] using hProgress
          refine ⟨⟨round, hRound⟩, ⟨1, by decide⟩, ?_⟩
          intro candidate hLess
          exact hPrefix candidate (lt_of_lt_of_le hLess hCap)
      | witness trial word passed => exact False.elim hCap
      | found word => exact False.elim hCap
      | aborted => exact False.elim hCap
  | recheckFirst round firstWord secondWord used => exact False.elim hCap
  | recheckSecond round firstWord secondWord used => exact False.elim hCap
  | found firstWord secondWord => exact False.elim hCap
  | aborted => exact False.elim hCap

def EverPrimeCap {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  ∃ steps : Nat, PrimeCapPhase (keyPhaseAt witnessPass
    (runStateAt witnessPass (fun index => bytes index ω) steps).answers)

theorem ever_prime_cap_covered {Ω : Type*} (bytes : Nat → Ω → Fin 256) :
    {ω | EverPrimeCap bytes ω} ⊆ {ω | AnyFullMissedSearch bytes ω} := by
  rintro ω ⟨steps, hCap⟩
  exact primeCapPhase_full_missed bytes ω _ (keyProgress_runStateAt bytes ω steps) hCap

theorem ever_prime_cap_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPrime : PrimePopulationLowerBound) :
    P.real {ω | EverPrimeCap bytes ω} ≤ (1 : ℝ) / 2^183 :=
  (measureReal_mono (ever_prime_cap_covered bytes)).trans
    (any_full_missed_search_probability P bytes hIndependent hMeasurable hUniform hPrime)

end Cryptopals.Rsa39PrimeCapCoverage
