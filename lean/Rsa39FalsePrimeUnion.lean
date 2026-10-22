import Rsa39QuarterPrefixLaw
import Rsa39ReportedPassingSlots

/-!
The reported-false-prime event is covered by one of the source's finite
candidate slots. Each slot has an adaptive 80-witness `2^-160` tail, giving
`2^26 · 2^-160 = 2^-134` without charging for possible candidate words or
for the final observation time.
-/

namespace Cryptopals.Rsa39FalsePrimeUnion

open Cryptopals.Rsa39QuarterPrefixLaw
open Cryptopals.Rsa39QuarterSelected
open Cryptopals.Rsa39ReportedPassingSlots
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

abbrev CandidateSlot := RoundIndex × SideIndex × CandidateIndex

def EverFalsePrimeReport {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  ∃ final : Nat, FalsePrimeReport bytes final ω

theorem false_prime_report_covered
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (hQuarter : ∀ word : Nat,
      ¬Nat.Prime (candidateWord word) →
        4 * (passingSamples (candidateWord word)).card ≤
          candidateWord word - 3)
    (hFalse : EverFalsePrimeReport bytes ω) :
    ω ∈ ⋃ slot : CandidateSlot,
      {ω | QuarterPassingPrefix bytes slot.1 slot.2.1
        slot.2.2 80 ω} := by
  obtain ⟨final, hReport⟩ := hFalse
  rcases false_prime_report_has_passing_run bytes ω final hReport with
    ⟨round, trial, word, hComposite, hRun⟩ |
    ⟨round, trial, word, hComposite, hRun⟩
  · apply Set.mem_iUnion.mpr
    refine ⟨(round, ⟨0, by decide⟩, trial), ?_⟩
    exact passingRun_implies_quarterPrefix bytes round
      ⟨0, by decide⟩ trial word ω (hQuarter word hComposite) hRun
  · apply Set.mem_iUnion.mpr
    refine ⟨(round, ⟨1, by decide⟩, trial), ?_⟩
    exact passingRun_implies_quarterPrefix bytes round
      ⟨1, by decide⟩ trial word ω (hQuarter word hComposite) hRun

theorem false_prime_report_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hQuarter : ∀ word : Nat,
      ¬Nat.Prime (candidateWord word) →
        4 * (passingSamples (candidateWord word)).card ≤
          candidateWord word - 3) :
    P.real {ω | EverFalsePrimeReport bytes ω} ≤
      (1 : ℝ) / 2^134 := by
  classical
  let event (slot : CandidateSlot) : Set Ω :=
    {ω | QuarterPassingPrefix bytes slot.1 slot.2.1
      slot.2.2 80 ω}
  have hCoverage : {ω | EverFalsePrimeReport bytes ω} ⊆
      ⋃ slot : CandidateSlot, event slot := by
    intro ω hFalse
    exact false_prime_report_covered bytes ω hQuarter hFalse
  have hSlot : ∀ slot : CandidateSlot,
      P.real (event slot) ≤ (1 : ℝ) / 2^160 := by
    intro slot
    exact quarterPrefix_eighty_probability P bytes hIndependent
      hMeasurable hUniform slot.1 slot.2.1 slot.2.2
  calc
    P.real {ω | EverFalsePrimeReport bytes ω} ≤
        P.real (⋃ slot : CandidateSlot, event slot) :=
      measureReal_mono hCoverage
    _ ≤ ∑ slot : CandidateSlot, P.real (event slot) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ _slot : CandidateSlot, (1 : ℝ) / 2^160 := by
      apply Finset.sum_le_sum
      intro slot _
      exact hSlot slot
    _ = (1 : ℝ) / 2^134 := by
      simp [CandidateSlot, RoundIndex, SideIndex, CandidateIndex]
      norm_num

end Cryptopals.Rsa39FalsePrimeUnion
