import Rsa39RecheckAbort

/-!
One source-level budget covers every unsound reported key, recheck abort,
and bounded-sampler exhaustion. Recheck failures and wrong reports share
the accepted-composite event and are not charged as separate prime errors.
Prime-search and pair-search exhaustion remain separate obligations.
-/

namespace Cryptopals.Rsa39SourceClassificationFault

open Cryptopals.Rsa39AcceptedComposite
open Cryptopals.Rsa39RecheckAbort
open Cryptopals.Rsa39ReportedKeySound
open Cryptopals.Rsa39FalsePrimeUnion
open Cryptopals.Rsa39ReportedPassingSlots
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

theorem unsound_report_accepted_composite
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (hUnsound : EverUnsoundReportedKey bytes ω) :
    EverAcceptedComposite bytes ω := by
  obtain ⟨final, firstWord, secondWord, hFound, hFalse⟩ :=
    unsound_report_covered bytes hUnsound
  rcases hFalse with hFirst | hSecond
  · exact ⟨final, firstWord, by simp [hFound, AcceptedFactor], hFirst⟩
  · exact ⟨final, secondWord, by simp [hFound, AcceptedFactor], hSecond⟩

def SourceClassificationFault {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  EverUnsoundReportedKey bytes ω ∨ EverRecheckAbort bytes ω ∨
    observedSamplerFault witnessPass bytes ω

theorem source_classification_fault_covered
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) :
    {ω | SourceClassificationFault bytes ω} ⊆
      {ω | EverAcceptedComposite bytes ω} ∪
        {ω | observedSamplerFault witnessPass bytes ω} := by
  intro ω hFault
  rcases hFault with hReport | hRecheck | hSampler
  · exact Or.inl (unsound_report_accepted_composite bytes ω hReport)
  · exact recheck_abort_covered bytes ω hRecheck
  · exact Or.inr hSampler

theorem source_classification_fault_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hQuarter : ∀ word : Nat, ¬Nat.Prime (candidateWord word) →
      4 * (passingSamples (candidateWord word)).card ≤ candidateWord word - 3) :
    P.real {ω | SourceClassificationFault bytes ω} ≤
        (1 : ℝ) / 2^134 + 1 / 2^222 ∧
      P.real {ω | SourceClassificationFault bytes ω} < (1 : ℝ) / 2^133 := by
  have hBound : P.real {ω | SourceClassificationFault bytes ω} ≤
      (1 : ℝ) / 2^134 + 1 / 2^222 := by
    exact (measureReal_mono (source_classification_fault_covered bytes)).trans
      ((measureReal_union_le _ _).trans (add_le_add
        (accepted_composite_probability P bytes hIndependent hMeasurable hUniform hQuarter)
        (observedSamplerFault_probability P witnessPass bytes hIndependent
          hMeasurable hUniform)))
  exact ⟨hBound, lt_of_le_of_lt hBound (by norm_num)⟩

end Cryptopals.Rsa39SourceClassificationFault
