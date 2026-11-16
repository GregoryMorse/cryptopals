import Rsa39PassingPrefixCausal

/-!
Select only actual candidate-witness calls whose modulus has the named
strong-liar quarter bound. This packages an adaptively chosen modulus in a
finite option type, so the probability proof will not union over moduli.
-/

namespace Cryptopals.Rsa39QuarterSelected

open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PassingPrefixEvent
open Cryptopals.Rsa39ReportedPassingSlots
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39SourceCursor

def QuarterEligible (choice : SlotChoice) : Prop :=
  4 * (passingSamples (choice.2.2.toCallSpec.bound + 3)).card ≤
    choice.2.2.toCallSpec.bound

abbrev QuarterChoice := {choice : SlotChoice // QuarterEligible choice}

noncomputable def quarterFilter
    (selected : Option SlotChoice) : Option QuarterChoice := by
  classical
  exact match selected with
    | none => none
    | some choice =>
        if h : QuarterEligible choice then some ⟨choice, h⟩ else none

theorem quarterFilter_of_some (choice : SlotChoice)
    (hQuarter : QuarterEligible choice) :
    quarterFilter (some choice) = some ⟨choice, hQuarter⟩ := by
  classical
  unfold quarterFilter
  simp only [dite_eq_left hQuarter]

theorem quarterFilter_some_source (selected : Option SlotChoice)
    (choice : QuarterChoice)
    (hFilter : quarterFilter selected = some choice) :
    selected = some choice.val := by
  classical
  cases selected with
  | none => simp [quarterFilter] at hFilter
  | some actual =>
      by_cases hQuarter : QuarterEligible actual
      · have hSome : some (⟨actual, hQuarter⟩ : QuarterChoice) =
            some choice := by
          simpa only [quarterFilter, dite_eq_left hQuarter] using hFilter
        have hVal := congrArg Subtype.val (Option.some.inj hSome)
        exact congrArg some hVal
      · have hNone : (none : Option QuarterChoice) = some choice := by
          simpa only [quarterFilter, dite_eq_right hQuarter]
            using hFilter
        cases hNone

noncomputable def selectedQuarterSlot {Ω : Type*}
    (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (ordinal : Fin 80) (ω : Ω) :
    Option QuarterChoice :=
  quarterFilter (selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨ordinal.val + 1, by omega⟩)) ω)

theorem selectedQuarterSlot_of_selected
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (ordinal : Fin 80) (ω : Ω)
    (choice : SlotChoice) (hQuarter : QuarterEligible choice)
    (hSelected : selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨ordinal.val + 1, by omega⟩)) ω = some choice) :
    selectedQuarterSlot bytes round side trial ordinal ω =
      some ⟨choice, hQuarter⟩ := by
  change quarterFilter (selectedSlot witnessPass bytes
    (.inl (round, side, trial,
      ⟨ordinal.val + 1, by omega⟩)) ω) = _
  rw [hSelected]
  exact quarterFilter_of_some choice hQuarter

theorem selectedQuarterSlot_source
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (ordinal : Fin 80) (ω : Ω)
    (choice : QuarterChoice)
    (hSelected : selectedQuarterSlot bytes round side trial
      ordinal ω = some choice) :
    selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨ordinal.val + 1, by omega⟩)) ω = some choice.val := by
  exact quarterFilter_some_source _ choice hSelected

def QuarterPassingSlot {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (ordinal : Fin 80) (ω : Ω) : Prop :=
  ∃ choice : QuarterChoice,
    selectedQuarterSlot bytes round side trial ordinal ω = some choice ∧
    ∃ value : Nat,
      (sampleLoop choice.val.2.2.toCallSpec.bound
        choice.val.2.2.toCallSpec.width
        (fun index => bytes index ω) 256 choice.val.2.1.val).1 =
          some value ∧
      witnessPass (choice.val.2.2.toCallSpec.bound + 3)
        (2 + value) = true

def QuarterPassingPrefix {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (count : Nat) (ω : Ω) : Prop :=
  ∀ ordinal : Fin 80, ordinal.val < count →
    QuarterPassingSlot bytes round side trial ordinal ω

theorem quarterEligible_of_word
    (word : Nat) (choice : SlotChoice)
    (hSpec : choice.2.2.toCallSpec = witnessSpec (candidateWord word))
    (hQuarter : 4 * (passingSamples (candidateWord word)).card ≤
      candidateWord word - 3) : QuarterEligible choice := by
  have hModulus : 3 ≤ candidateWord word := by
    have hLower := Cryptopals.Rsa39MillerRabinHost.candidateWord_at_least_five
      word
    omega
  have hRestore : candidateWord word - 3 + 3 =
      candidateWord word := Nat.sub_add_cancel hModulus
  unfold QuarterEligible
  rw [hSpec]
  change 4 * (passingSamples (candidateWord word - 3 + 3)).card ≤
    candidateWord word - 3
  rw [hRestore]
  exact hQuarter

theorem passingSlot_implies_quarterPassingSlot
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (ordinal : Fin 80) (ω : Ω)
    (hQuarter : 4 * (passingSamples (candidateWord word)).card ≤
      candidateWord word - 3)
    (hPass : PassingSlot bytes round side trial word ordinal ω) :
    QuarterPassingSlot bytes round side trial ordinal ω := by
  obtain ⟨choice, hSelected, hSpec, value, hSample,
    hVerdict⟩ := hPass
  let hEligible := quarterEligible_of_word word choice hSpec hQuarter
  let eligible : QuarterChoice := ⟨choice, hEligible⟩
  refine ⟨eligible, ?_, value, ?_, ?_⟩
  · exact selectedQuarterSlot_of_selected bytes round side trial
      ordinal ω choice hEligible hSelected
  · rw [hSpec]
    simpa only [witnessSpec] using hSample
  · rw [hSpec]
    have hLower := Cryptopals.Rsa39MillerRabinHost.candidateWord_at_least_five
      word
    have hRestore : candidateWord word - 3 + 3 =
        candidateWord word := Nat.sub_add_cancel (by omega)
    simpa only [witnessSpec, hRestore] using hVerdict

theorem passingRun_implies_quarterPrefix
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat) (ω : Ω)
    (hQuarter : 4 * (passingSamples (candidateWord word)).card ≤
      candidateWord word - 3)
    (hRun : PassingRun bytes round side trial word ω) :
    QuarterPassingPrefix bytes round side trial 80 ω := by
  intro ordinal _
  exact passingSlot_implies_quarterPassingSlot bytes round side trial
    word ordinal ω hQuarter (hRun ordinal)

end Cryptopals.Rsa39QuarterSelected
