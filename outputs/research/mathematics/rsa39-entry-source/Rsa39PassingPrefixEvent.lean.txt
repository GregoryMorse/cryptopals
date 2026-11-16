import Rsa39ReportedPassingSlots
import Rsa39SourceWitnessStep
import Rsa39OptionalWitnessPrefixTail

/-!
The reported 80-slot passing event is a source-controller transition event
at every ordinal. This is the deterministic `hNext` input of the optional
adaptive witness-tail law; its past-byte measurability is still separate.
-/

namespace Cryptopals.Rsa39PassingPrefixEvent

open Cryptopals.Rsa39ReportedPassingSlots
open Cryptopals.Rsa39SourceWitnessStep
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39OptionalWitnessPrefixTail
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

def filterSlotSpec (expected : CallSpec) :
    Option SlotChoice → Option SlotChoice
  | none => none
  | some choice =>
      if choice.2.2.toCallSpec = expected then some choice else none

theorem filterSlotSpec_eq_some_iff
    (expected : CallSpec) (selected : Option SlotChoice)
    (choice : SlotChoice) :
    filterSlotSpec expected selected = some choice ↔
      selected = some choice ∧ choice.2.2.toCallSpec = expected := by
  cases selected with
  | none => simp [filterSlotSpec]
  | some actual =>
      by_cases hSpec : actual.2.2.toCallSpec = expected
      · simp only [filterSlotSpec, hSpec, ite_true,
          Option.some.injEq]
        constructor
        · intro hEqual
          subst choice
          exact ⟨rfl, hSpec⟩
        · exact And.left
      · simp only [filterSlotSpec, hSpec, ite_false,
          reduceCtorEq, false_iff]
        rintro ⟨hEqual, hChoiceSpec⟩
        cases hEqual
        exact hSpec hChoiceSpec

noncomputable def selectedCandidateSlot {Ω : Type*}
    (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (ordinal : Fin 80) (ω : Ω) : Option SlotChoice :=
  filterSlotSpec (witnessSpec (candidateWord word))
    (selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨ordinal.val + 1, by omega⟩)) ω)

noncomputable def selectedCandidateSlotAt {Ω : Type*}
    (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word k : Nat) (ω : Ω) :
    Option SlotChoice :=
  if hk : k < 80 then
    selectedCandidateSlot bytes round side trial word ⟨k, hk⟩ ω
  else none

theorem selectedCandidateSlot_eq_some_iff
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (ordinal : Fin 80) (ω : Ω) (choice : SlotChoice) :
    selectedCandidateSlot bytes round side trial word
        ordinal ω = some choice ↔
      selectedSlot witnessPass bytes
        (.inl (round, side, trial,
          ⟨ordinal.val + 1, by omega⟩)) ω = some choice ∧
      choice.2.2.toCallSpec = witnessSpec (candidateWord word) := by
  exact filterSlotSpec_eq_some_iff
    (witnessSpec (candidateWord word)) _ choice

theorem passingSlot_iff_source_transition
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (ordinal : Fin 80) (ω : Ω) :
    PassingSlot bytes round side trial word ordinal ω ↔
      ∃ choice : SlotChoice,
        selectedCandidateSlot bytes round side trial
          word ordinal ω = some choice ∧
        primePhaseStep witnessPass
          (.witness trial.val word ordinal.val)
          (sampleLoop (candidateWord word - 3) 128
            (fun index => bytes index ω) 256 choice.2.1.val).1 =
              (if ordinal.val + 1 = 80 then .found word
               else .witness trial.val word (ordinal.val + 1)) := by
  simp only [PassingSlot]
  constructor
  · rintro ⟨choice, hSelected, hSpec, value, hSample, hPass⟩
    refine ⟨choice, ?_, ?_⟩
    · exact (selectedCandidateSlot_eq_some_iff bytes round side
        trial word ordinal ω choice).mpr ⟨hSelected, hSpec⟩
    · apply (witness_step_success_iff trial.val word ordinal.val
        choice.2.1.val (fun index => bytes index ω)).mpr
      exact ⟨value, hSample, hPass⟩
  · rintro ⟨choice, hSelected, hStep⟩
    have hPass := (witness_step_success_iff trial.val word
      ordinal.val choice.2.1.val (fun index => bytes index ω)).mp hStep
    obtain ⟨value, hSample, hVerdict⟩ := hPass
    have hPair : selectedSlot witnessPass bytes
        (.inl (round, side, trial,
          ⟨ordinal.val + 1, by omega⟩)) ω = some choice ∧
        choice.2.2.toCallSpec = witnessSpec (candidateWord word) :=
      (selectedCandidateSlot_eq_some_iff bytes round side
        trial word ordinal ω choice).mp hSelected
    exact ⟨choice, hPair.1, hPair.2, value, hSample, hVerdict⟩

theorem passingPrefix_next_event
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word k : Nat)
    (hk : k < 80) :
    {ω | PassingPrefix bytes round side trial word (k + 1) ω} =
      ⋃ choice : SlotChoice,
        ({ω | selectedCandidateSlotAt bytes round side trial word k ω =
            some choice} ∩
          {ω | PassingPrefix bytes round side trial word k ω}) ∩
        {ω | primePhaseStep witnessPass
          (.witness trial.val word k)
          (sampleLoop (candidateWord word - 3) 128
            (fun index => bytes index ω) 256 choice.2.1.val).1 =
              (if k + 1 = 80 then .found word
               else .witness trial.val word (k + 1))} := by
  ext ω
  rw [Set.mem_ofPred_eq, (passingPrefix_succ bytes round side
    trial word k hk ω)]
  have hSlot := passingSlot_iff_source_transition bytes round side
    trial word ⟨k, hk⟩ ω
  simp only [Set.mem_iUnion, Set.mem_inter_iff, Set.mem_ofPred_eq]
  constructor
  · rintro ⟨hPrefix, hCurrent⟩
    obtain ⟨choice, hSelected, hStep⟩ := hSlot.mp hCurrent
    have hAt : selectedCandidateSlotAt bytes round side trial word
        k ω = some choice := by
      simpa only [selectedCandidateSlotAt, dite_eq_left hk]
        using hSelected
    exact ⟨choice, ⟨hAt, hPrefix⟩, hStep⟩
  · rintro ⟨choice, ⟨hSelected, hPrefix⟩, hStep⟩
    refine ⟨hPrefix, hSlot.mpr ⟨choice, ?_, ?_⟩⟩
    · simpa only [selectedCandidateSlotAt, dite_eq_left hk]
        using hSelected
    · exact hStep

/-- The 80-call false-prime event has the desired `2^-160` bound once its
composite strong-liar count and past-byte prefix fibers are supplied. The
next bridge must discharge those fibers for the actual source controller. -/
theorem passingRun_probability_of_prefix_fibers
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (hQuarter : 4 * (passingSamples (candidateWord word)).card ≤
      candidateWord word - 3)
    (hPrefixCurrent : ∀ k < 80, ∀ choice : SlotChoice,
      ∃ pastEvent : Set (Finset.range choice.2.1.val → Fin 256),
        MeasurableSet pastEvent ∧
        ({ω | selectedCandidateSlotAt bytes round side trial word k ω =
            some choice} ∩
          {ω | PassingPrefix bytes round side trial word k ω}) =
            pastBytes bytes choice.2.1.val ⁻¹' pastEvent) :
    P.real {ω | PassingRun bytes round side trial word ω} ≤
      (1 : ℝ) / 2^160 := by
  classical
  have hTail := eighty_optional_source_witness_prefix_tail
    P bytes hIndependent hMeasurable hUniform
    (fun k => {ω | PassingPrefix bytes round side trial word k ω})
    (fun k ω => selectedCandidateSlotAt bytes round side trial word k ω)
    (fun _ choice => choice.2.1.val)
    (fun _ _ => word) (fun _ _ => trial.val)
    (fun k _ => k)
    (fun _ _ _ => hQuarter)
    hPrefixCurrent
    (fun k hk => passingPrefix_next_event bytes round side trial
      word k hk)
  have hInitial : {ω : Ω |
      PassingPrefix bytes round side trial word 0 ω} = Set.univ := by
    ext ω
    simp [passingPrefix_zero]
  have hFinal : {ω : Ω |
      PassingRun bytes round side trial word ω} =
      {ω | PassingPrefix bytes round side trial word 80 ω} := by
    ext ω
    exact passingRun_iff_prefix_eighty bytes round side trial word ω
  rw [hFinal] at *
  rw [hInitial] at hTail
  simpa using hTail

end Cryptopals.Rsa39PassingPrefixEvent
