import Rsa39PairSearchProgress
import Rsa39CertifiedPairTail

/-!
An actual pair-round cap, at any observation time, implies the certified
256-round rejected-hit history or an actual composite passing run. Clean
pair-cap exhaustion has the 2^-160 tail; the composite event is charged once
alongside report/recheck errors in the final source failure composition.
-/

namespace Cryptopals.Rsa39PairCapCoverage

open Cryptopals.Rsa39PairSearchProgress
open Cryptopals.Rsa39CompositeRun
open Cryptopals.Rsa39PairHistoryEvent
open Cryptopals.Rsa39CertifiedBadPairs
open Cryptopals.Rsa39CertifiedPairTail
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

def PairCapPhase : KeyPhase → Prop
  | .first round _ => 256 ≤ round
  | .second round _ _ => 256 ≤ round
  | .recheckFirst round _ _ _ => 256 ≤ round
  | .recheckSecond round _ _ _ => 256 ≤ round
  | _ => False

theorem pairCapPhase_history {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (phase : KeyPhase) (hProgress : PairProgress bytes ω phase) (hCap : PairCapPhase phase) :
    BadHitPrefix bytes certifiedBadPairs 256 ω := by
  cases phase with
  | first round prime =>
      intro earlier hLess; exact hProgress earlier (lt_of_lt_of_le hLess hCap)
  | second round firstWord prime =>
      intro earlier hLess; exact hProgress earlier (lt_of_lt_of_le hLess hCap)
  | recheckFirst round firstWord secondWord used =>
      intro earlier hLess; exact hProgress earlier (lt_of_lt_of_le hLess hCap)
  | recheckSecond round firstWord secondWord used =>
      intro earlier hLess; exact hProgress earlier (lt_of_lt_of_le hLess hCap)
  | found firstWord secondWord => exact False.elim hCap
  | aborted => exact False.elim hCap

def EverPairCap {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  ∃ steps : Nat, PairCapPhase (keyPhaseAt witnessPass
    (runStateAt witnessPass (fun index => bytes index ω) steps).answers)

theorem pair_cap_history_or_composite {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (hCap : EverPairCap bytes ω) :
    BadHitPrefix bytes certifiedBadPairs 256 ω ∨ EverCompositeRun bytes ω := by
  by_cases hComposite : EverCompositeRun bytes ω
  · exact Or.inr hComposite
  · obtain ⟨steps, hCap⟩ := hCap
    have hProgress := pairProgress_runStateAt bytes ω steps hComposite
    exact Or.inl (pairCapPhase_history bytes ω _ hProgress hCap)

def CleanPairCap {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  EverPairCap bytes ω ∧ ¬EverCompositeRun bytes ω

theorem clean_pair_cap_covered {Ω : Type*} (bytes : Nat → Ω → Fin 256) :
    {ω | CleanPairCap bytes ω} ⊆ {ω | BadHitPrefix bytes certifiedBadPairs 256 ω} := by
  rintro ω ⟨hCap, hClean⟩
  rcases pair_cap_history_or_composite bytes ω hCap with hHistory | hComposite
  · exact hHistory
  · exact False.elim (hClean hComposite)

theorem clean_pair_cap_probability
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPublished : PublishedThetaBound) :
    P.real {ω | CleanPairCap bytes ω} ≤ (1 : ℝ) / 2^160 :=
  (measureReal_mono (clean_pair_cap_covered bytes)).trans
    (full_certified_bad_history_probability P bytes hIndependent hMeasurable hUniform hPublished)

theorem pair_cap_probability
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPublished : PublishedThetaBound)
    (hQuarter : ∀ word : Nat, ¬Nat.Prime (candidateWord word) →
      4 * (passingSamples (candidateWord word)).card ≤ candidateWord word - 3) :
    P.real {ω | EverPairCap bytes ω} ≤ (1 : ℝ) / 2^160 + 1 / 2^134 := by
  have hCoverage : {ω | EverPairCap bytes ω} ⊆
      {ω | BadHitPrefix bytes certifiedBadPairs 256 ω} ∪ {ω | EverCompositeRun bytes ω} := by
    intro ω hCap
    exact pair_cap_history_or_composite bytes ω hCap
  exact (measureReal_mono hCoverage).trans ((measureReal_union_le _ _).trans (add_le_add
    (full_certified_bad_history_probability P bytes hIndependent hMeasurable hUniform hPublished)
    (composite_run_probability P bytes hIndependent hMeasurable hUniform hQuarter)))

end Cryptopals.Rsa39PairCapCoverage
