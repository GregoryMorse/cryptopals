import Rsa39FirstHitLaw
import Rsa39SelectedCallCausal

/-!
First-hit events can be carried into a later search using the actual source
call order. In particular, the first prime's hit is past-byte information
at every selected second-search candidate call, not a future condition.
-/

namespace Cryptopals.Rsa39FirstHitCausal

open Cryptopals.Rsa39FirstHitLaw
open Cryptopals.Rsa39CoreSubsetLaw
open Cryptopals.Rsa39SelectedCallCausal
open Cryptopals.Rsa39PassingPrefixCausal
open Cryptopals.Rsa39CandidatePrefixEvent
open Cryptopals.Rsa39CandidatePrefixCausal
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ExecutionOrder
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39FreshOffset
open MeasureTheory

theorem draw_before_call_replay
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (first second : Ω)
    (round : RoundIndex) (side : SideIndex) (trial : CandidateIndex)
    (later : CallSlot) (previousChoice currentChoice : SlotChoice)
    (hRank : chronologicalRank (.inl (round, side, trial, ⟨0, by decide⟩)) < chronologicalRank later)
    (hPrevious : selectedDraw bytes round side trial first = some previousChoice)
    (hCurrent : selectedSlot witnessPass bytes later first = some currentChoice)
    (hBytes : ∀ index < currentChoice.2.1.val, bytes index first = bytes index second) :
    selectedDraw bytes round side trial second = some previousChoice ∧
      sampleLoop (2^1024) 129 (fun index => bytes index first) 256 previousChoice.2.1.val =
        sampleLoop (2^1024) 129 (fun index => bytes index second) 256 previousChoice.2.1.val := by
  have hPair := (selectedDraw_eq_some_iff bytes round side trial first previousChoice).mp hPrevious
  have hReplay := ordered_selected_sampler_causal bytes first second
    (.inl (round, side, trial, ⟨0, by decide⟩)) later previousChoice currentChoice
    hRank hPair.1 hCurrent hBytes
  have hSample := hReplay.2
  rw [hPair.2] at hSample
  exact ⟨(selectedDraw_eq_some_iff bytes round side trial second previousChoice).mpr
    ⟨hReplay.1, hPair.2⟩, hSample⟩

theorem missedDraw_before_call_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (first second : Ω)
    (round : RoundIndex) (side : SideIndex) (trial : CandidateIndex)
    (later : CallSlot) (choice : SlotChoice)
    (hRank : chronologicalRank (.inl (round, side, trial, ⟨0, by decide⟩)) < chronologicalRank later)
    (hCurrent : selectedSlot witnessPass bytes later first = some choice)
    (hMiss : MissedDraw bytes round side trial first)
    (hBytes : ∀ index < choice.2.1.val, bytes index first = bytes index second) :
    MissedDraw bytes round side trial second := by
  obtain ⟨previous, hSelected, word, hSome, hNot⟩ := hMiss
  have hReplay := draw_before_call_replay bytes first second round side trial later previous choice
    hRank hSelected hCurrent hBytes
  refine ⟨previous, hReplay.1, word, ?_, hNot⟩
  rw [← hReplay.2]
  exact hSome

theorem firstHit_before_call_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (first second : Ω)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core)
    (later : CallSlot) (choice : SlotChoice)
    (hBefore : ∀ trial : CandidateIndex,
      chronologicalRank (.inl (round, side, trial, ⟨0, by decide⟩)) < chronologicalRank later)
    (hCurrent : selectedSlot witnessPass bytes later first = some choice)
    (hHit : first ∈ FirstHitOn bytes round side cores Set.univ)
    (hBytes : ∀ index < choice.2.1.val, bytes index first = bytes index second) :
    second ∈ FirstHitOn bytes round side cores Set.univ := by
  obtain ⟨trial, hTrial⟩ := Set.mem_iUnion.mp hHit
  obtain ⟨previous, hFiber, word, hSome, hCore⟩ := Set.mem_iUnion.mp hTrial
  have hReplay := draw_before_call_replay bytes first second round side trial later previous choice
    (hBefore trial) hFiber.1 hCurrent hBytes
  apply Set.mem_iUnion.mpr
  refine ⟨trial, Set.mem_iUnion.mpr ⟨previous, ⟨hReplay.1, ?_, Set.mem_univ _⟩, word, ?_, hCore⟩⟩
  · intro earlier hLess
    exact missedDraw_before_call_causal bytes first second round side earlier later choice
      (hBefore earlier) hCurrent (hFiber.2.1 earlier hLess) hBytes
  · rw [← hReplay.2]
    exact hSome

theorem prefixCondition_of_causal
    {Ω : Type*} [MeasurableSpace Ω] (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex) (current : Set Ω)
    (hCausal : ∀ (trial : CandidateIndex) (choice : SlotChoice) (first second : Ω),
      selectedDraw bytes round side trial first = some choice → first ∈ current →
      (∀ index < choice.2.1.val, bytes index first = bytes index second) → second ∈ current) :
    PrefixCondition bytes round side current := by
  intro trial choice
  let event : Set Ω := {ω | selectedDraw bytes round side trial ω = some choice} ∩
    ({ω | MissedPrefix bytes round side trial.val ω} ∩ current)
  let pastEvent : Set (Finset.range choice.2.1.val → Fin 256) :=
    {prior | ∃ ω, pastBytes bytes choice.2.1.val ω = prior ∧ ω ∈ event}
  refine ⟨pastEvent, (Set.toFinite _).measurableSet, ?_⟩
  change event = pastBytes bytes choice.2.1.val ⁻¹' pastEvent
  ext ω
  constructor
  · intro hEvent; exact ⟨ω, rfl, hEvent⟩
  · rintro ⟨witness, hPast, hEvent⟩
    have hBytes : ∀ index < choice.2.1.val, bytes index witness = bytes index ω := by
      intro index hIndex
      have hSame := congrArg (fun prior => prior ⟨index, Finset.mem_range.mpr hIndex⟩) hPast
      simpa only [pastBytes] using hSame
    have hPair := (selectedDraw_eq_some_iff bytes round side trial witness choice).mp hEvent.1
    have hRaw := selected_slot_causal bytes witness ω
      (.inl (round, side, trial, ⟨0, by decide⟩)) choice hPair.1 hBytes
    exact ⟨(selectedDraw_eq_some_iff bytes round side trial ω choice).mpr ⟨hRaw, hPair.2⟩,
      missedPrefix_causal bytes witness ω round side trial choice hEvent.1 hEvent.2.1 hBytes,
      hCausal trial choice witness ω hEvent.1 hEvent.2.2 hBytes⟩

theorem second_search_firstHit_prefix_condition
    {Ω : Type*} [MeasurableSpace Ω] (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (cores : Finset Core) :
    PrefixCondition bytes round ⟨1, by decide⟩
      (FirstHitOn bytes round ⟨0, by decide⟩ cores Set.univ) := by
  apply prefixCondition_of_causal
  intro trial choice first second hSelected hHit hBytes
  exact firstHit_before_call_causal bytes first second round ⟨0, by decide⟩ cores
    (.inl (round, ⟨1, by decide⟩, trial, ⟨0, by decide⟩)) choice
    (fun earlier => first_search_before_second round earlier _ trial _)
    ((selectedDraw_eq_some_iff bytes round ⟨1, by decide⟩ trial first choice).mp hSelected).1 hHit hBytes

theorem earlier_round_firstHit_prefix_condition
    {Ω : Type*} [MeasurableSpace Ω] (bytes : Nat → Ω → Fin 256)
    (earlier later : RoundIndex) (hRound : earlier.val < later.val)
    (oldSide newSide : SideIndex) (cores : Finset Core) :
    PrefixCondition bytes later newSide (FirstHitOn bytes earlier oldSide cores Set.univ) := by
  apply prefixCondition_of_causal
  intro trial choice first second hSelected hHit hBytes
  exact firstHit_before_call_causal bytes first second earlier oldSide cores
    (.inl (later, newSide, trial, ⟨0, by decide⟩)) choice
    (fun oldTrial => rank_before_next_round _ _ earlier later rfl rfl hRound)
    ((selectedDraw_eq_some_iff bytes later newSide trial first choice).mp hSelected).1 hHit hBytes

end Cryptopals.Rsa39FirstHitCausal
