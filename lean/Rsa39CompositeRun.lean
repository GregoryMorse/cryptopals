import Rsa39AcceptedComposite

/-!
Every actual eighty-call passing run on a composite is charged, including
a second factor discarded immediately by the pair test. Retained-factor
events are subsets of this broader event and share the same finite union.
-/

namespace Cryptopals.Rsa39CompositeRun

open Cryptopals.Rsa39AcceptedComposite
open Cryptopals.Rsa39FalsePrimeUnion
open Cryptopals.Rsa39QuarterPrefixLaw
open Cryptopals.Rsa39QuarterSelected
open Cryptopals.Rsa39ReportedPassingSlots
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

def EverCompositeRun {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  ∃ round : RoundIndex, ∃ side : SideIndex, ∃ trial : CandidateIndex, ∃ word : Nat,
    ¬Nat.Prime (candidateWord word) ∧ PassingRun bytes round side trial word ω

theorem retained_composite_has_run {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (hRetained : EverAcceptedComposite bytes ω) : EverCompositeRun bytes ω := by
  obtain ⟨final, word, hAccepted, hComposite⟩ := hRetained
  have hOrigin := accepted_factor_has_origin _ word hAccepted
  obtain ⟨round, side, trial, hRun⟩ := completed_origin_has_passing_run bytes ω final word hOrigin
  exact ⟨round, side, trial, word, hComposite, hRun⟩

theorem composite_run_covered {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (hQuarter : ∀ word : Nat, ¬Nat.Prime (candidateWord word) →
      4 * (passingSamples (candidateWord word)).card ≤ candidateWord word - 3)
    (hComposite : EverCompositeRun bytes ω) :
    ω ∈ ⋃ slot : CandidateSlot,
      {ω | QuarterPassingPrefix bytes slot.1 slot.2.1 slot.2.2 80 ω} := by
  obtain ⟨round, side, trial, word, hComposite, hRun⟩ := hComposite
  exact Set.mem_iUnion.mpr ⟨(round, side, trial),
    passingRun_implies_quarterPrefix bytes round side trial word ω (hQuarter word hComposite) hRun⟩

theorem composite_run_probability
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hQuarter : ∀ word : Nat, ¬Nat.Prime (candidateWord word) →
      4 * (passingSamples (candidateWord word)).card ≤ candidateWord word - 3) :
    P.real {ω | EverCompositeRun bytes ω} ≤ (1 : ℝ) / 2^134 := by
  classical
  let event (slot : CandidateSlot) : Set Ω :=
    {ω | QuarterPassingPrefix bytes slot.1 slot.2.1 slot.2.2 80 ω}
  have hCover : {ω | EverCompositeRun bytes ω} ⊆ ⋃ slot, event slot := by
    intro ω hComposite
    exact composite_run_covered bytes ω hQuarter hComposite
  calc
    P.real {ω | EverCompositeRun bytes ω} ≤ P.real (⋃ slot, event slot) := measureReal_mono hCover
    _ ≤ ∑ slot, P.real (event slot) := measureReal_iUnion_fintype_le _
    _ ≤ ∑ _slot : CandidateSlot, (1 : ℝ) / 2^160 := by
      apply Finset.sum_le_sum
      intro slot _
      exact quarterPrefix_eighty_probability P bytes hIndependent hMeasurable hUniform slot.1 slot.2.1 slot.2.2
    _ = (1 : ℝ) / 2^134 := by simp [CandidateSlot, RoundIndex, SideIndex, CandidateIndex]; norm_num

end Cryptopals.Rsa39CompositeRun
