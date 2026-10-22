import Rsa39StoppedPhase
import Rsa39AllAbortCoverage
import Rsa39SourceClassificationFault

/-!
Wrong-key OR no-key probability for the actual bounded byte interpreter.
Composite acceptance is charged once across unsound reports, rechecks and
pair retries. Both published-number-theory premises remain visible in the
the signatures; this file does not discharge the strong-liar count.
-/

namespace Cryptopals.Rsa39SourceTotalFailure

open Cryptopals.Rsa39StoppedPhase
open Cryptopals.Rsa39AllAbortCoverage
open Cryptopals.Rsa39SourceClassificationFault
open Cryptopals.Rsa39ReportedKeySound
open Cryptopals.Rsa39CompositeRun
open Cryptopals.Rsa39PairCapCoverage
open Cryptopals.Rsa39PrimeCapCoverage
open Cryptopals.Rsa39PairHistoryEvent
open Cryptopals.Rsa39CertifiedBadPairs
open Cryptopals.Rsa39CertifiedPairTail
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

def WrongOrNoKey {Ω : Type*} (bytes : Nat → Ω → Fin 256) (steps : Nat) (ω : Ω) : Prop :=
  ¬∃ firstWord secondWord : Nat,
    keyPhaseAt witnessPass (runStateAt witnessPass
      (fun index => bytes index ω) steps).answers = .found firstWord secondWord ∧
    SourceKeySound firstWord secondWord

theorem wrong_or_no_key_covered {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (steps : Nat) (hBudget : 2^34 ≤ steps) :
    {ω | WrongOrNoKey bytes steps ω} ⊆
      {ω | EverCompositeRun bytes ω} ∪
        ({ω | observedSamplerFault witnessPass bytes ω} ∪
          ({ω | EverPrimeCap bytes ω} ∪ {ω | BadHitPrefix bytes certifiedBadPairs 256 ω})) := by
  intro ω hFailure
  rcases source_stopped_cases bytes ω steps hBudget with hFound | hAbort | hPrime | hPair
  · obtain ⟨firstWord, secondWord, hFound⟩ := hFound
    have hUnsound : ¬SourceKeySound firstWord secondWord := by
      intro hSound
      exact hFailure ⟨firstWord, secondWord, hFound, hSound⟩
    exact Or.inl (retained_composite_has_run bytes ω
      (unsound_report_accepted_composite bytes ω ⟨steps, firstWord, secondWord, hFound, hUnsound⟩))
  · rcases source_abort_covered bytes ω steps hAbort with hComposite | hSampler
    · exact Or.inl hComposite
    · exact Or.inr (Or.inl hSampler)
  · exact Or.inr (Or.inr (Or.inl hPrime))
  · rcases pair_cap_history_or_composite bytes ω hPair with hHistory | hComposite
    · exact Or.inr (Or.inr (Or.inr hHistory))
    · exact Or.inl hComposite

theorem wrong_or_no_key_probability
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPublished : PublishedThetaBound)
    (hQuarter : ∀ word : Nat, ¬Nat.Prime (candidateWord word) →
      4 * (passingSamples (candidateWord word)).card ≤ candidateWord word - 3)
    (steps : Nat) (hBudget : 2^34 ≤ steps) :
    P.real {ω | WrongOrNoKey bytes steps ω} ≤
        (1 : ℝ) / 2^134 + (1 / 2^222 + (1 / 2^183 + 1 / 2^160)) ∧
      P.real {ω | WrongOrNoKey bytes steps ω} < (1 : ℝ) / 2^128 := by
  have hComposite := composite_run_probability P bytes hIndependent hMeasurable hUniform hQuarter
  have hSampler := observedSamplerFault_probability P witnessPass bytes hIndependent hMeasurable hUniform
  have hPrime := ever_prime_cap_probability P bytes hIndependent hMeasurable hUniform
    (source_band_counts_from_published hPublished).1
  have hPair := full_certified_bad_history_probability P bytes hIndependent hMeasurable hUniform hPublished
  have hBound : P.real {ω | WrongOrNoKey bytes steps ω} ≤
      (1 : ℝ) / 2^134 + (1 / 2^222 + (1 / 2^183 + 1 / 2^160)) := by
    exact (measureReal_mono (wrong_or_no_key_covered bytes steps hBudget)).trans
      ((measureReal_union_le _ _).trans (add_le_add hComposite
        ((measureReal_union_le _ _).trans (add_le_add hSampler
          ((measureReal_union_le _ _).trans (add_le_add hPrime hPair))))))
  exact ⟨hBound, lt_of_le_of_lt hBound (by norm_num)⟩

end Cryptopals.Rsa39SourceTotalFailure
