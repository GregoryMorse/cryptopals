import Rsa39FalsePrimeUnion

/-!
An accepted composite need not reach a final report: it may later fail a
recheck or cause a pair retry. Retained accepted factors have the same eighty
actual passing calls as reported factors. All such events share one finite
candidate-slot union, including factors from abandoned pair rounds.
-/

namespace Cryptopals.Rsa39AcceptedComposite

open Cryptopals.Rsa39FalsePrimeUnion
open Cryptopals.Rsa39QuarterPrefixLaw
open Cryptopals.Rsa39QuarterSelected
open Cryptopals.Rsa39ReportedPassingSlots
open Cryptopals.Rsa39ReportedWitnessRun
open Cryptopals.Rsa39WitnessOrigin
open Cryptopals.Rsa39WitnessRun
open Cryptopals.Rsa39WitnessLog
open Cryptopals.Rsa39KeyWitnessLog
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

/-- Factors whose initial eighty-witness search has already finished. -/
def AcceptedFactor : KeyPhase → Nat → Prop
  | .second _ firstWord _, word => word = firstWord
  | .recheckFirst _ firstWord secondWord _, word =>
      word = firstWord ∨ word = secondWord
  | .recheckSecond _ firstWord secondWord _, word =>
      word = firstWord ∨ word = secondWord
  | .found firstWord secondWord, word =>
      word = firstWord ∨ word = secondWord
  | _, _ => False

def CompletedOrigin (answers : List (Option Nat)) (word : Nat) : Prop :=
  (∃ round values, FirstOrigin round word values answers ∧
    CompleteWitnesses word values) ∨
  (∃ round firstWord firstValues values,
    SecondOrigin round firstWord firstValues word values answers ∧
      CompleteWitnesses word values)

theorem accepted_factor_has_origin
    (answers : List (Option Nat)) (word : Nat)
    (hAccepted : AcceptedFactor (keyPhaseAt witnessPass answers) word) :
    CompletedOrigin answers word := by
  rw [← eraseKey_loggedAt] at hAccepted
  have hGood := goodKey_loggedAt answers
  have hOrigin := originKey_loggedAt answers
  cases hLogged : loggedKeyAt answers with
  | first round prime => simp [eraseKey, AcceptedFactor, hLogged] at hAccepted
  | second round firstWord firstValues prime =>
      simp only [hLogged, eraseKey, AcceptedFactor] at hAccepted
      subst word
      rw [hLogged] at hGood hOrigin
      exact Or.inl ⟨round, firstValues, hOrigin.1, hGood.1⟩
  | recheckFirst round firstWord firstValues secondWord secondValues used =>
      simp only [hLogged, eraseKey, AcceptedFactor] at hAccepted
      rw [hLogged] at hGood hOrigin
      rcases hAccepted with rfl | rfl
      · exact Or.inl ⟨round, firstValues, hOrigin.1, hGood.1⟩
      · exact Or.inr ⟨round, firstWord, firstValues, secondValues,
          hOrigin.2, hGood.2⟩
  | recheckSecond round firstWord firstValues secondWord secondValues used =>
      simp only [hLogged, eraseKey, AcceptedFactor] at hAccepted
      rw [hLogged] at hGood hOrigin
      rcases hAccepted with rfl | rfl
      · exact Or.inl ⟨round, firstValues, hOrigin.1, hGood.1⟩
      · exact Or.inr ⟨round, firstWord, firstValues, secondValues,
          hOrigin.2, hGood.2⟩
  | found firstWord firstValues secondWord secondValues =>
      simp only [hLogged, eraseKey, AcceptedFactor] at hAccepted
      rw [hLogged] at hGood hOrigin
      obtain ⟨round, hFirst, hSecond⟩ := hOrigin
      rcases hAccepted with rfl | rfl
      · exact Or.inl ⟨round, firstValues, hFirst, hGood.1⟩
      · exact Or.inr ⟨round, firstWord, firstValues, secondValues,
          hSecond, hGood.2⟩
  | aborted => simp [hLogged, eraseKey, AcceptedFactor] at hAccepted

theorem complete_samples_pass (word : Nat) (values : List Nat)
    (hComplete : CompleteWitnesses word values) :
    ∀ k < 80,
      witnessPass (candidateWord word) (2 + sampleAt values k) = true := by
  intro k hk
  have hIndex : k < values.length := by rw [hComplete.1]; exact hk
  simpa [sampleAt, List.getElem?_eq_getElem hIndex] using
    hComplete.2.1 values[k] (List.getElem_mem hIndex)

theorem completed_origin_has_passing_run
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final word : Nat)
    (hOrigin : CompletedOrigin
      (runStateAt witnessPass (fun index => bytes index ω) final).answers word) :
    ∃ round : RoundIndex, ∃ side : SideIndex, ∃ trial : CandidateIndex,
      PassingRun bytes round side trial word ω := by
  rcases hOrigin with ⟨round, values, hOrigin, hComplete⟩ |
      ⟨round, firstWord, firstValues, values, hOrigin, hComplete⟩
  · obtain ⟨trial, start, _, _, _, hRound, hTrial,
        hStartAnswers, hStart, _, hSamples⟩ :=
      first_origin_source_samples bytes ω final round word values hOrigin hComplete
    have hStartSource : loggedKeyAt
        (runStateAt witnessPass (fun index => bytes index ω) start).answers =
          .first round (.witness trial word []) := by
      rw [hStartAnswers]; exact hStart
    have hPass := complete_samples_pass word values hComplete
    refine ⟨⟨round, hRound⟩, ⟨0, by decide⟩, ⟨trial, hTrial⟩, ?_⟩
    intro ordinal
    obtain ⟨choice, hSelected, _, hCursor, hSpec⟩ :=
      first_run_selected_slots bytes ω start round trial word
        (sampleAt values) hStartSource hRound hTrial hSamples hPass
        ordinal.val ordinal.isLt
    refine ⟨choice, hSelected, hSpec, sampleAt values ordinal.val, ?_,
      hPass ordinal.val ordinal.isLt⟩
    rw [hCursor]
    exact hSamples ordinal.val ordinal.isLt
  · obtain ⟨trial, start, _, _, _, hRound, hTrial,
        hStartAnswers, hStart, _, hSamples⟩ :=
      second_origin_source_samples bytes ω final round firstWord word
        firstValues values hOrigin hComplete
    have hStartSource : loggedKeyAt
        (runStateAt witnessPass (fun index => bytes index ω) start).answers =
          .second round firstWord firstValues (.witness trial word []) := by
      rw [hStartAnswers]; exact hStart
    have hPass := complete_samples_pass word values hComplete
    refine ⟨⟨round, hRound⟩, ⟨1, by decide⟩, ⟨trial, hTrial⟩, ?_⟩
    intro ordinal
    obtain ⟨choice, hSelected, _, hCursor, hSpec⟩ :=
      second_run_selected_slots bytes ω start round firstWord trial word
        firstValues (sampleAt values) hStartSource hRound hTrial hSamples hPass
        ordinal.val ordinal.isLt
    refine ⟨choice, hSelected, hSpec, sampleAt values ordinal.val, ?_,
      hPass ordinal.val ordinal.isLt⟩
    rw [hCursor]
    exact hSamples ordinal.val ordinal.isLt

def EverAcceptedComposite {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  ∃ final word : Nat,
    AcceptedFactor (keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) final).answers) word ∧
    ¬Nat.Prime (candidateWord word)

theorem accepted_composite_covered
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (hQuarter : ∀ word : Nat, ¬Nat.Prime (candidateWord word) →
      4 * (passingSamples (candidateWord word)).card ≤ candidateWord word - 3)
    (hComposite : EverAcceptedComposite bytes ω) :
    ω ∈ ⋃ slot : CandidateSlot,
      {ω | QuarterPassingPrefix bytes slot.1 slot.2.1 slot.2.2 80 ω} := by
  obtain ⟨final, word, hAccepted, hComposite⟩ := hComposite
  have hOrigin := accepted_factor_has_origin _ word hAccepted
  obtain ⟨round, side, trial, hRun⟩ :=
    completed_origin_has_passing_run bytes ω final word hOrigin
  exact Set.mem_iUnion.mpr ⟨(round, side, trial),
    passingRun_implies_quarterPrefix bytes round side trial word ω
      (hQuarter word hComposite) hRun⟩

theorem accepted_composite_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hQuarter : ∀ word : Nat, ¬Nat.Prime (candidateWord word) →
      4 * (passingSamples (candidateWord word)).card ≤ candidateWord word - 3) :
    P.real {ω | EverAcceptedComposite bytes ω} ≤ (1 : ℝ) / 2^134 := by
  classical
  let event (slot : CandidateSlot) : Set Ω :=
    {ω | QuarterPassingPrefix bytes slot.1 slot.2.1 slot.2.2 80 ω}
  have hCoverage : {ω | EverAcceptedComposite bytes ω} ⊆
      ⋃ slot : CandidateSlot, event slot := by
    intro ω hComposite
    exact accepted_composite_covered bytes ω hQuarter hComposite
  calc
    P.real {ω | EverAcceptedComposite bytes ω} ≤
        P.real (⋃ slot : CandidateSlot, event slot) := measureReal_mono hCoverage
    _ ≤ ∑ slot : CandidateSlot, P.real (event slot) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ _slot : CandidateSlot, (1 : ℝ) / 2^160 := by
      apply Finset.sum_le_sum
      intro slot _
      exact quarterPrefix_eighty_probability P bytes hIndependent
        hMeasurable hUniform slot.1 slot.2.1 slot.2.2
    _ = (1 : ℝ) / 2^134 := by
      simp [CandidateSlot, RoundIndex, SideIndex, CandidateIndex]
      norm_num

end Cryptopals.Rsa39AcceptedComposite
