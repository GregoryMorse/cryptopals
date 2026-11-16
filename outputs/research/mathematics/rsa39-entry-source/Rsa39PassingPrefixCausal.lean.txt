import Rsa39PassingPrefixEvent
import Rsa39SelectedSlotOrder

/-!
Prefix causality for the actual selected RSA witness slots. The selected
sampler specification is part of each passing event, so its consumed bytes
end no later than the next selected call's starting cursor.
-/

namespace Cryptopals.Rsa39PassingPrefixCausal

open Cryptopals.Rsa39PassingPrefixEvent
open Cryptopals.Rsa39ReportedPassingSlots
open Cryptopals.Rsa39SelectedSlotOrder
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39WitnessRun
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

theorem runStateAt_cursor_mono
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (first later : Nat) (hOrder : first ≤ later) :
    (runStateAt witnessPass
      (fun index => bytes index ω) first).cursor ≤
      (runStateAt witnessPass
        (fun index => bytes index ω) later).cursor := by
  have hShift : first + (later - first) = later :=
    Nat.add_sub_of_le hOrder
  rw [← hShift]
  change (stateAt (chooseKey witnessPass)
      (fun index => bytes index ω) first sourceStart).cursor ≤
    (stateAt (chooseKey witnessPass)
      (fun index => bytes index ω) (first + (later - first))
      sourceStart).cursor
  rw [stateAt_add]
  exact stateAt_cursor_le (chooseKey witnessPass)
    (fun index => bytes index ω) (later - first)
    (stateAt (chooseKey witnessPass)
      (fun index => bytes index ω) first sourceStart)

/-- If two OS streams agree before a selected call's byte cursor, they
select the same source call at the same step and cursor. -/
theorem selected_slot_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (first second : Ω) (slot : CallSlot) (choice : SlotChoice)
    (hSelected : selectedSlot witnessPass bytes slot first =
      some choice)
    (hBytes : ∀ index < choice.2.1.val,
      bytes index first = bytes index second) :
    selectedSlot witnessPass bytes slot second = some choice := by
  have hVisit := (selectedSlot_eq_some_iff witnessPass bytes slot
    first choice).mp hSelected
  have hState : runStateAt witnessPass
      (fun index => bytes index first) choice.1.val =
      runStateAt witnessPass
        (fun index => bytes index second) choice.1.val := by
    apply stateAt_causal (chooseKey witnessPass)
      (fun index => bytes index first)
      (fun index => bytes index second)
      choice.1.val sourceStart
    intro index hIndex
    apply hBytes index
    rw [← hVisit.2]
    exact hIndex
  apply (selectedSlot_eq_some_iff witnessPass bytes slot
    second choice).mpr
  change tagKey witnessPass
      (runStateAt witnessPass
        (fun index => bytes index second) choice.1.val) =
        some (slot, choice.2.2.toCallSpec) ∧
      (runStateAt witnessPass
        (fun index => bytes index second) choice.1.val).cursor =
          choice.2.1.val
  rw [← hState]
  exact hVisit

/-- The sampled result at an earlier witness ordinal is already determined
by the byte prefix before a later selected ordinal's starting cursor. -/
theorem earlier_selected_sample_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (first second : Ω)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex)
    (earlier later : Fin 80) (hOrdinal : earlier.val < later.val)
    (previousChoice currentChoice : SlotChoice) (value : Nat)
    (hPrevious : selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨earlier.val + 1, by omega⟩)) first = some previousChoice)
    (hCurrent : selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨later.val + 1, by omega⟩)) first = some currentChoice)
    (hSample : (sampleLoop previousChoice.2.2.toCallSpec.bound
      previousChoice.2.2.toCallSpec.width
      (fun index => bytes index first) 256
      previousChoice.2.1.val).1 = some value)
    (hBytes : ∀ index < currentChoice.2.1.val,
      bytes index first = bytes index second) :
    selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨earlier.val + 1, by omega⟩)) second = some previousChoice ∧
    (sampleLoop previousChoice.2.2.toCallSpec.bound
      previousChoice.2.2.toCallSpec.width
      (fun index => bytes index second) 256
      previousChoice.2.1.val).1 = some value := by
  have hTime := earlier_witness_selected_before bytes first
    round side trial earlier later hOrdinal previousChoice
    currentChoice hPrevious hCurrent
  have hPreviousVisit :=
    (selectedSlot_eq_some_iff witnessPass bytes
      (.inl (round, side, trial,
        ⟨earlier.val + 1, by omega⟩)) first previousChoice).mp
        hPrevious
  have hCurrentVisit :=
    (selectedSlot_eq_some_iff witnessPass bytes
      (.inl (round, side, trial,
        ⟨later.val + 1, by omega⟩)) first currentChoice).mp
        hCurrent
  let previousState := runStateAt witnessPass
    (fun index => bytes index first) previousChoice.1.val
  have hChoose : chooseKey witnessPass previousState =
      some previousChoice.2.2.toCallSpec := by
    have hTag : tagKey witnessPass previousState =
        some ((.inl (round, side, trial,
          ⟨earlier.val + 1, by omega⟩)),
          previousChoice.2.2.toCallSpec) := hPreviousVisit.1
    rw [chooseKey, hTag]
    rfl
  have hNextCursor :
      (runStateAt witnessPass
        (fun index => bytes index first)
        (previousChoice.1.val + 1)).cursor =
      (sampleLoop previousChoice.2.2.toCallSpec.bound
        previousChoice.2.2.toCallSpec.width
        (fun index => bytes index first) 256
        previousChoice.2.1.val).2 := by
    change (advance (chooseKey witnessPass)
      (fun index => bytes index first) previousState).cursor = _
    simp only [advance, hChoose]
    rw [← hPreviousVisit.2]
  have hEndBound :
      (sampleLoop previousChoice.2.2.toCallSpec.bound
        previousChoice.2.2.toCallSpec.width
        (fun index => bytes index first) 256
        previousChoice.2.1.val).2 ≤ currentChoice.2.1.val := by
    have hCursorOrder := runStateAt_cursor_mono bytes first
      (previousChoice.1.val + 1) currentChoice.1.val
      (by omega)
    rw [hNextCursor, hCurrentVisit.2] at hCursorOrder
    exact hCursorOrder
  have hPreviousCursorBound :
      previousChoice.2.1.val ≤ currentChoice.2.1.val := by
    have hCursorOrder := runStateAt_cursor_mono bytes first
      previousChoice.1.val currentChoice.1.val (by omega)
    rw [hPreviousVisit.2, hCurrentVisit.2] at hCursorOrder
    exact hCursorOrder
  have hPreviousSecond := selected_slot_causal bytes first second
    (.inl (round, side, trial,
      ⟨earlier.val + 1, by omega⟩)) previousChoice hPrevious
    (by
      intro index hIndex
      exact hBytes index (lt_of_lt_of_le hIndex hPreviousCursorBound))
  have hSameSample := sampleLoop_congr_consumed
    previousChoice.2.2.toCallSpec.bound
    previousChoice.2.2.toCallSpec.width 256 previousChoice.2.1.val
    (fun index => bytes index first)
    (fun index => bytes index second)
    (by
      intro index hIndex
      exact hBytes index (lt_of_lt_of_le hIndex hEndBound))
  refine ⟨hPreviousSecond, ?_⟩
  rw [← hSameSample]
  exact hSample

/-- A passed earlier witness can be replayed from the bytes preceding any
later selected ordinal of the same candidate. The exact-spec conjunct is
essential: it makes the event's sampler consumption match the source. -/
theorem earlier_passing_slot_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (first second : Ω)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (earlier later : Fin 80) (hOrdinal : earlier.val < later.val)
    (currentChoice : SlotChoice)
    (hCurrent : selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨later.val + 1, by omega⟩)) first = some currentChoice)
    (hEarlier : PassingSlot bytes round side trial word
      earlier first)
    (hBytes : ∀ index < currentChoice.2.1.val,
      bytes index first = bytes index second) :
    PassingSlot bytes round side trial word earlier second := by
  obtain ⟨previousChoice, hPrevious, hSpec, value,
    hSample, hPass⟩ := hEarlier
  have hTime := earlier_witness_selected_before bytes first
    round side trial earlier later hOrdinal previousChoice
    currentChoice hPrevious hCurrent
  have hPreviousVisit :=
    (selectedSlot_eq_some_iff witnessPass bytes
      (.inl (round, side, trial,
        ⟨earlier.val + 1, by omega⟩)) first previousChoice).mp
        hPrevious
  have hCurrentVisit :=
    (selectedSlot_eq_some_iff witnessPass bytes
      (.inl (round, side, trial,
        ⟨later.val + 1, by omega⟩)) first currentChoice).mp
        hCurrent
  let previousState := runStateAt witnessPass
    (fun index => bytes index first) previousChoice.1.val
  have hChoose : chooseKey witnessPass previousState =
      some previousChoice.2.2.toCallSpec := by
    have hTag : tagKey witnessPass previousState =
        some ((.inl (round, side, trial,
          ⟨earlier.val + 1, by omega⟩)),
          previousChoice.2.2.toCallSpec) := hPreviousVisit.1
    rw [chooseKey, hTag]
    rfl
  have hNextCursor :
      (runStateAt witnessPass
        (fun index => bytes index first)
        (previousChoice.1.val + 1)).cursor =
      (sampleLoop previousChoice.2.2.toCallSpec.bound
        previousChoice.2.2.toCallSpec.width
        (fun index => bytes index first) 256
        previousChoice.2.1.val).2 := by
    change (advance (chooseKey witnessPass)
      (fun index => bytes index first) previousState).cursor = _
    simp only [advance, hChoose]
    rw [← hPreviousVisit.2]
  have hEndBound :
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index first) 256
        previousChoice.2.1.val).2 ≤ currentChoice.2.1.val := by
    have hCursorOrder := runStateAt_cursor_mono bytes first
      (previousChoice.1.val + 1) currentChoice.1.val
      (by omega)
    rw [hNextCursor, hCurrentVisit.2] at hCursorOrder
    have hBound : previousChoice.2.2.toCallSpec.bound =
        candidateWord word - 3 := by
      calc
        _ = (witnessSpec (candidateWord word)).bound :=
          congrArg CallSpec.bound hSpec
        _ = candidateWord word - 3 := rfl
    have hWidth : previousChoice.2.2.toCallSpec.width = 128 := by
      calc
        _ = (witnessSpec (candidateWord word)).width :=
          congrArg CallSpec.width hSpec
        _ = 128 := rfl
    rw [hBound, hWidth] at hCursorOrder
    exact hCursorOrder
  have hPreviousCursorBound :
      previousChoice.2.1.val ≤ currentChoice.2.1.val := by
    have hCursorOrder := runStateAt_cursor_mono bytes first
      previousChoice.1.val currentChoice.1.val (by omega)
    rw [hPreviousVisit.2, hCurrentVisit.2] at hCursorOrder
    exact hCursorOrder
  have hPreviousSecond := selected_slot_causal bytes first second
    (.inl (round, side, trial,
      ⟨earlier.val + 1, by omega⟩)) previousChoice hPrevious
    (by
      intro index hIndex
      exact hBytes index (lt_of_lt_of_le hIndex hPreviousCursorBound))
  have hSameSample := sampleLoop_congr_consumed
    (candidateWord word - 3) 128 256 previousChoice.2.1.val
    (fun index => bytes index first)
    (fun index => bytes index second)
    (by
      intro index hIndex
      exact hBytes index (lt_of_lt_of_le hIndex hEndBound))
  refine ⟨previousChoice, hPreviousSecond, hSpec, value, ?_, hPass⟩
  rw [← hSameSample]
  exact hSample

theorem passingPrefix_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (first second : Ω)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (current : Fin 80) (currentChoice : SlotChoice)
    (hCurrent : selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨current.val + 1, by omega⟩)) first = some currentChoice)
    (hPrefix : PassingPrefix bytes round side trial word
      current.val first)
    (hBytes : ∀ index < currentChoice.2.1.val,
      bytes index first = bytes index second) :
    PassingPrefix bytes round side trial word current.val second := by
  intro earlier hOrdinal
  exact earlier_passing_slot_causal bytes first second round side
    trial word earlier current hOrdinal currentChoice hCurrent
    (hPrefix earlier hOrdinal) hBytes

/-- The selected call together with all previous passing witnesses is a
cylinder over bytes strictly before its starting cursor. -/
theorem selected_passingPrefix_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (current : Fin 80) (choice : SlotChoice) :
    ∃ pastEvent : Set (Finset.range choice.2.1.val → Fin 256),
      MeasurableSet pastEvent ∧
      ({ω | selectedCandidateSlot bytes round side trial word
          current ω = some choice} ∩
        {ω | PassingPrefix bytes round side trial word
          current.val ω}) =
        pastBytes bytes choice.2.1.val ⁻¹' pastEvent := by
  let event : Set Ω :=
    {ω | selectedCandidateSlot bytes round side trial word
      current ω = some choice} ∩
      {ω | PassingPrefix bytes round side trial word current.val ω}
  let pastEvent : Set (Finset.range choice.2.1.val → Fin 256) :=
    {prior | ∃ ω, pastBytes bytes choice.2.1.val ω = prior ∧
      ω ∈ event}
  refine ⟨pastEvent, (Set.toFinite _).measurableSet, ?_⟩
  change event = pastBytes bytes choice.2.1.val ⁻¹' pastEvent
  ext ω
  constructor
  · intro hEvent
    exact ⟨ω, rfl, hEvent⟩
  · rintro ⟨witness, hPast, hEvent⟩
    have hBytes : ∀ index < choice.2.1.val,
        bytes index witness = bytes index ω := by
      intro index hIndex
      have hMember : index ∈ Finset.range choice.2.1.val :=
        Finset.mem_range.mpr hIndex
      have hSame := congrArg
        (fun prior => prior ⟨index, hMember⟩) hPast
      simpa only [pastBytes] using hSame
    have hSelected : selectedCandidateSlot bytes round side
        trial word current witness = some choice := hEvent.1
    have hPair := (selectedCandidateSlot_eq_some_iff bytes round
      side trial word current witness choice).mp hSelected
    have hRawSecond := selected_slot_causal bytes witness ω
      (.inl (round, side, trial,
        ⟨current.val + 1, by omega⟩)) choice hPair.1 hBytes
    have hSelectedSecond : selectedCandidateSlot bytes round side
        trial word current ω = some choice :=
      (selectedCandidateSlot_eq_some_iff bytes round side trial
        word current ω choice).mpr ⟨hRawSecond, hPair.2⟩
    exact ⟨hSelectedSecond,
      passingPrefix_causal bytes witness ω round side trial word
        current choice hPair.1 hEvent.2 hBytes⟩

/-- For every fixed candidate slot and candidate word, the actual source
passes eighty adaptively selected witness calls with probability at most
`2^-160`, under IID uniform OS bytes and the strong-liar quarter premise. -/
theorem passingRun_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (hQuarter : 4 * (Cryptopals.Rsa39WitnessTable.passingSamples
      (candidateWord word)).card ≤ candidateWord word - 3) :
    P.real {ω | PassingRun bytes round side trial word ω} ≤
      (1 : ℝ) / 2^160 := by
  apply passingRun_probability_of_prefix_fibers P bytes
    hIndependent hMeasurable hUniform round side trial word hQuarter
  intro k hk choice
  have hFiber := selected_passingPrefix_fiber_is_prefix bytes
    round side trial word ⟨k, hk⟩ choice
  simpa only [selectedCandidateSlotAt, dite_eq_left hk]
    using hFiber

end Cryptopals.Rsa39PassingPrefixCausal
